//! Shared in-process mock DNS server used by integration tests.
#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use sofia_sresolv::wire::{
    Header, Packet, Question, RData, RecordType, ResourceRecord, ResponseCode,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poison| poison.into_inner())
}

pub fn canonical(name: &str) -> String {
    if name == "." {
        return ".".to_owned();
    }
    let mut canonical = name.trim_end_matches('.').to_ascii_lowercase();
    canonical.push('.');
    canonical
}

pub fn a(owner: &str, address: Ipv4Addr) -> ResourceRecord {
    ResourceRecord::new(canonical(owner), 60, RData::A(address))
}

pub fn aaaa(owner: &str, address: Ipv6Addr) -> ResourceRecord {
    ResourceRecord::new(canonical(owner), 60, RData::Aaaa(address))
}

pub fn cname(owner: &str, target: &str) -> ResourceRecord {
    ResourceRecord::new(canonical(owner), 60, RData::Cname(canonical(target)))
}

pub fn ptr(owner: &str, target: &str) -> ResourceRecord {
    ResourceRecord::new(canonical(owner), 60, RData::Ptr(canonical(target)))
}

pub fn srv(owner: &str, priority: u16, weight: u16, port: u16, target: &str) -> ResourceRecord {
    ResourceRecord::new(
        canonical(owner),
        60,
        RData::Srv {
            priority,
            weight,
            port,
            target: canonical(target),
        },
    )
}

pub fn naptr(
    owner: &str,
    order: u16,
    preference: u16,
    flags: &str,
    services: &str,
    replacement: &str,
) -> ResourceRecord {
    ResourceRecord::new(
        canonical(owner),
        60,
        RData::Naptr {
            order,
            preference,
            flags: flags.to_owned(),
            services: services.to_owned(),
            regexp: String::new(),
            replacement: canonical(replacement),
        },
    )
}

pub fn soa(owner: &str, minimum: u32) -> ResourceRecord {
    ResourceRecord::new(
        canonical(owner),
        60,
        RData::Soa {
            mname: canonical("ns.example.com"),
            rname: canonical("hostmaster.example.com"),
            serial: 1,
            refresh: 7200,
            retry: 600,
            expire: 3_600_000,
            minimum,
        },
    )
}

pub struct DnsZone {
    records: HashMap<(String, u16), Vec<ResourceRecord>>,
    known_names: HashSet<String>,
    negative_soa: Option<ResourceRecord>,
    chain_cname_answers: bool,
}

impl Default for DnsZone {
    fn default() -> Self {
        Self {
            records: HashMap::new(),
            known_names: HashSet::new(),
            negative_soa: None,
            chain_cname_answers: true,
        }
    }
}

impl DnsZone {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn without_cname_chaining(mut self) -> Self {
        self.chain_cname_answers = false;
        self
    }

    pub fn insert(&mut self, record: ResourceRecord) {
        let owner = canonical(&record.name);
        self.known_names.insert(owner.clone());
        if matches!(record.data, RData::Soa { .. }) && self.negative_soa.is_none() {
            self.negative_soa = Some(record.clone());
        }
        self.records
            .entry((owner, record.record_type().code()))
            .or_default()
            .push(record);
    }

    fn exact(&self, owner: &str, qtype: RecordType) -> Vec<ResourceRecord> {
        if qtype == RecordType::Any {
            return self
                .records
                .iter()
                .filter(|((name, _), _)| name == owner)
                .flat_map(|(_, records)| records.clone())
                .collect();
        }
        self.records
            .get(&(owner.to_owned(), qtype.code()))
            .cloned()
            .unwrap_or_default()
    }

    fn collect_answer(
        &self,
        owner: &str,
        qtype: RecordType,
        depth: usize,
        visited: &mut Vec<String>,
    ) -> Vec<ResourceRecord> {
        if depth > 8 || visited.iter().any(|seen| seen == owner) {
            return Vec::new();
        }
        visited.push(owner.to_owned());
        let direct = self.exact(owner, qtype);
        if !direct.is_empty() {
            return direct;
        }
        if qtype == RecordType::Cname {
            return Vec::new();
        }

        let mut result = Vec::new();
        for alias in self.exact(owner, RecordType::Cname) {
            result.push(alias.clone());
            if self.chain_cname_answers {
                if let RData::Cname(target) = &alias.data {
                    result.extend(self.collect_answer(target, qtype, depth + 1, visited));
                }
            }
        }
        result
    }

    fn response_for(&self, query: &Packet) -> Packet {
        let mut response = Packet {
            header: Header::response_for(&query.header),
            questions: query.questions.clone(),
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
        };
        let Some(question) = query.questions.first() else {
            response.header.response_code = ResponseCode::FormatError;
            return response;
        };
        let owner = canonical(&question.name);
        response.answers = self.collect_answer(&owner, question.qtype, 0, &mut Vec::new());
        if response.answers.is_empty() {
            if let Some(soa) = &self.negative_soa {
                response.authorities.push(soa.clone());
            }
            if !self.known_names.contains(&owner) {
                response.header.response_code = ResponseCode::NameError;
            }
        } else if self.chain_cname_answers
            && question.qtype != RecordType::Cname
            && question.qtype != RecordType::Any
        {
            // A recursive answer can end in a CNAME whose terminal owner does
            // not exist. In that case the response carries the alias chain but
            // the RCODE describes the missing terminal name.
            if let Some(RData::Cname(target)) = response.answers.last().map(|record| &record.data) {
                if !self.known_names.contains(&canonical(target)) {
                    if let Some(soa) = &self.negative_soa {
                        response.authorities.push(soa.clone());
                    }
                    response.header.response_code = ResponseCode::NameError;
                }
            }
        }
        response
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryProtocol {
    Udp,
    Tcp,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryLogEntry {
    pub protocol: QueryProtocol,
    pub name: String,
    pub qtype: RecordType,
    pub id: u16,
}

#[derive(Default)]
struct ServerControl {
    drop_queries: bool,
    truncate_udp: bool,
    malformed_truncate_udp: bool,
    questionless_truncate_udp: bool,
    response_code: Option<ResponseCode>,
}

pub struct MockDnsServer {
    addr: SocketAddr,
    zone: Arc<Mutex<DnsZone>>,
    control: Arc<Mutex<ServerControl>>,
    wrong_id_once: Arc<AtomicBool>,
    queries: Arc<Mutex<Vec<QueryLogEntry>>>,
    udp_task: JoinHandle<()>,
    tcp_task: JoinHandle<()>,
}

impl MockDnsServer {
    pub async fn start(zone: DnsZone) -> Self {
        // DNS uses the same port for UDP and TCP. Allocate the TCP half with
        // port 0, then retry the paired UDP bind until both ephemeral halves
        // are held by this server. Binding UDP first and then a fixed TCP port
        // raced parallel test processes that could already own that TCP port.
        let mut pair = None;
        for _ in 0..100 {
            let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let addr = tcp.local_addr().unwrap();
            match UdpSocket::bind((Ipv4Addr::LOCALHOST, addr.port())).await {
                Ok(udp) => {
                    pair = Some((udp, tcp, addr));
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => continue,
                Err(error) => panic!("failed to bind mock DNS UDP socket: {error}"),
            }
        }
        let (udp, tcp, addr) = pair.expect("no ephemeral UDP/TCP port pair available");
        let zone = Arc::new(Mutex::new(zone));
        let control = Arc::new(Mutex::new(ServerControl::default()));
        let wrong_id_once = Arc::new(AtomicBool::new(false));
        let queries = Arc::new(Mutex::new(Vec::new()));

        let udp_task = {
            let zone = Arc::clone(&zone);
            let control = Arc::clone(&control);
            let wrong_id_once = Arc::clone(&wrong_id_once);
            let queries = Arc::clone(&queries);
            tokio::spawn(async move {
                let mut buffer = vec![0_u8; 4096];
                loop {
                    let (size, peer) = match udp.recv_from(&mut buffer).await {
                        Ok(result) => result,
                        Err(_) => continue,
                    };
                    let Ok(query) = Packet::decode(&buffer[..size]) else {
                        continue;
                    };
                    log_query(&queries, QueryProtocol::Udp, &query);
                    if lock(&control).drop_queries {
                        continue;
                    }
                    let mut response = lock(&zone).response_for(&query);
                    if let Some(code) = lock(&control).response_code {
                        response.header.response_code = code;
                        response.answers.clear();
                        response.authorities.clear();
                        response.additionals.clear();
                    }
                    let malformed_truncate = {
                        let control_state = lock(&control);
                        let malformed_truncate = control_state.malformed_truncate_udp;
                        let questionless_truncate = control_state.questionless_truncate_udp;
                        if control_state.truncate_udp || malformed_truncate || questionless_truncate
                        {
                            response.header.truncated = true;
                            response.answers.clear();
                            response.authorities.clear();
                            response.additionals.clear();
                        }
                        if questionless_truncate {
                            response.questions.clear();
                        }
                        malformed_truncate
                    };
                    if wrong_id_once.swap(false, Ordering::SeqCst) {
                        response.header.id = response.header.id.wrapping_add(1);
                    }
                    let encoded = response.encode().unwrap();
                    if malformed_truncate {
                        let truncated_len = encoded.len().saturating_sub(1);
                        let _ = udp.send_to(&encoded[..truncated_len], peer).await;
                    } else {
                        let _ = udp.send_to(&encoded, peer).await;
                    }
                }
            })
        };

        let tcp_task = {
            let zone = Arc::clone(&zone);
            let control = Arc::clone(&control);
            let queries = Arc::clone(&queries);
            tokio::spawn(async move {
                loop {
                    let (stream, _) = match tcp.accept().await {
                        Ok(result) => result,
                        Err(_) => continue,
                    };
                    tokio::spawn(handle_tcp_client(
                        stream,
                        Arc::clone(&zone),
                        Arc::clone(&control),
                        Arc::clone(&queries),
                    ));
                }
            })
        };

        Self {
            addr,
            zone,
            control,
            wrong_id_once,
            queries,
            udp_task,
            tcp_task,
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn add_record(&self, record: ResourceRecord) {
        lock(&self.zone).insert(record);
    }

    pub fn set_drop_queries(&self, drop: bool) {
        lock(&self.control).drop_queries = drop;
    }

    pub fn set_truncate_udp(&self, truncate: bool) {
        lock(&self.control).truncate_udp = truncate;
    }

    pub fn set_malformed_truncate_udp(&self, truncate: bool) {
        lock(&self.control).malformed_truncate_udp = truncate;
    }

    pub fn set_questionless_truncate_udp(&self, truncate: bool) {
        lock(&self.control).questionless_truncate_udp = truncate;
    }

    pub fn set_response_code(&self, code: ResponseCode) {
        lock(&self.control).response_code = Some(code);
    }

    pub fn send_wrong_id_once(&self) {
        self.wrong_id_once.store(true, Ordering::SeqCst);
    }

    pub fn queries(&self) -> Vec<QueryLogEntry> {
        lock(&self.queries).clone()
    }

    pub fn query_count(&self) -> usize {
        lock(&self.queries).len()
    }
}

impl Drop for MockDnsServer {
    fn drop(&mut self) {
        self.udp_task.abort();
        self.tcp_task.abort();
    }
}

fn log_query(queries: &Mutex<Vec<QueryLogEntry>>, protocol: QueryProtocol, packet: &Packet) {
    if let Some(Question {
        name,
        qtype,
        qclass: _,
    }) = packet.questions.first()
    {
        lock(queries).push(QueryLogEntry {
            protocol,
            name: canonical(name),
            qtype: *qtype,
            id: packet.header.id,
        });
    }
}

async fn handle_tcp_client(
    mut stream: TcpStream,
    zone: Arc<Mutex<DnsZone>>,
    control: Arc<Mutex<ServerControl>>,
    queries: Arc<Mutex<Vec<QueryLogEntry>>>,
) {
    loop {
        let mut length_buffer = [0_u8; 2];
        if stream.read_exact(&mut length_buffer).await.is_err() {
            return;
        }
        let length = usize::from(u16::from_be_bytes(length_buffer));
        let mut query_bytes = vec![0_u8; length];
        if stream.read_exact(&mut query_bytes).await.is_err() {
            return;
        }
        let Ok(query) = Packet::decode(&query_bytes) else {
            continue;
        };
        log_query(&queries, QueryProtocol::Tcp, &query);
        if lock(&control).drop_queries {
            continue;
        }
        let mut response = lock(&zone).response_for(&query);
        if let Some(code) = lock(&control).response_code {
            response.header.response_code = code;
            response.answers.clear();
            response.authorities.clear();
            response.additionals.clear();
        }
        let encoded = response.encode().unwrap();
        let length = (encoded.len() as u16).to_be_bytes();
        if stream.write_all(&length).await.is_err() || stream.write_all(&encoded).await.is_err() {
            return;
        }
    }
}

pub fn resolver_for(server: &MockDnsServer) -> sofia_sresolv::SresResolver {
    let config = sofia_sresolv::SresConfig::builder()
        .nameserver(server.addr())
        .timeout(std::time::Duration::from_millis(40))
        .attempts(2)
        .build();
    sofia_sresolv::SresResolver::new(config).unwrap()
}
