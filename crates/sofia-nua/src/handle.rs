//! Public operation handle and the commands it sends to the user-agent actor.

use bytes::Bytes;
use sofia_iptsec::AuthCredentials;
use tokio::sync::{mpsc, oneshot};

use crate::error::{NuaError, Result};
use crate::options::RequestOptions;

pub(crate) type CommandSender = mpsc::UnboundedSender<NuaCommand>;
pub(crate) type CommandResult = oneshot::Sender<Result<()>>;

#[derive(Debug)]
pub(crate) enum NuaCommand {
    RegisterHandle {
        id: u64,
        to_uri: String,
    },
    Handle {
        id: u64,
        remote_uri: String,
        command: HandleCommand,
        respond: CommandResult,
    },
    Shutdown {
        respond: CommandResult,
    },
}

#[derive(Clone, Debug)]
pub(crate) enum HandleCommand {
    Invite(RequestOptions),
    Respond {
        status: u16,
        phrase: Option<String>,
        options: Box<RequestOptions>,
    },
    Ack,
    Cancel,
    Bye,
    Update(RequestOptions),
    Register(RequestOptions),
    Unregister,
    Authenticate(AuthCredentials),
    Options(RequestOptions),
    Message {
        content_type: String,
        body: Bytes,
    },
    Subscribe {
        event: String,
        expires: u32,
    },
    Notify {
        state: String,
        content_type: String,
        body: Bytes,
    },
    Refer {
        refer_to: String,
    },
    Publish {
        event: String,
        body: Bytes,
    },
    Info {
        content_type: String,
        body: Bytes,
    },
}

/// A lightweight user-agent operation handle.
///
/// Handles are inexpensive clones of a command endpoint. All SIP state is
/// owned by the single user-agent actor, so cloning a handle does not split
/// dialog, authentication, or transaction state.
#[derive(Clone)]
pub struct NuaHandle {
    pub(crate) id: u64,
    pub(crate) remote_uri: String,
    pub(crate) commands: CommandSender,
}

impl std::fmt::Debug for NuaHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NuaHandle")
            .field("id", &self.id)
            .field("remote_uri", &self.remote_uri)
            .finish_non_exhaustive()
    }
}

impl PartialEq for NuaHandle {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl Eq for NuaHandle {}

impl std::hash::Hash for NuaHandle {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.id.hash(state);
    }
}

impl NuaHandle {
    pub(crate) fn new(id: u64, remote_uri: String, commands: CommandSender) -> Self {
        Self {
            id,
            remote_uri,
            commands,
        }
    }

    /// Stable numeric identifier for correlating events.
    #[must_use]
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Target URI associated with the handle when it was created or inferred
    /// from an incoming request.
    #[must_use]
    pub fn remote_uri(&self) -> &str {
        &self.remote_uri
    }

    async fn roundtrip(&self, command: HandleCommand) -> Result<()> {
        let (respond, result) = oneshot::channel();
        self.commands
            .send(NuaCommand::Handle {
                id: self.id,
                remote_uri: self.remote_uri.clone(),
                command,
                respond,
            })
            .map_err(|_| NuaError::Closed)?;
        result.await.map_err(|_| NuaError::Closed)?
    }

    /// Starts an outgoing INVITE or, in an established session, sends a
    /// re-INVITE with a fresh offer.
    pub async fn invite(&self, options: RequestOptions) -> Result<()> {
        self.roundtrip(HandleCommand::Invite(options)).await
    }

    /// Responds to the most recent unanswered incoming request associated
    /// with this handle.
    pub async fn respond(
        &self,
        status: u16,
        phrase: Option<&str>,
        options: RequestOptions,
    ) -> Result<()> {
        self.roundtrip(HandleCommand::Respond {
            status,
            phrase: phrase.map(str::to_owned),
            options: Box::new(options),
        })
        .await
    }

    /// Sends a pending end-to-end ACK when automatic ACK generation is off.
    pub async fn ack(&self) -> Result<()> {
        self.roundtrip(HandleCommand::Ack).await
    }

    /// Cancels an outstanding outgoing INVITE.
    pub async fn cancel(&self) -> Result<()> {
        self.roundtrip(HandleCommand::Cancel).await
    }

    /// Terminates an established session with BYE.
    pub async fn bye(&self) -> Result<()> {
        self.roundtrip(HandleCommand::Bye).await
    }

    /// Sends an in-dialog UPDATE with a fresh offer.
    pub async fn update(&self, options: RequestOptions) -> Result<()> {
        self.roundtrip(HandleCommand::Update(options)).await
    }

    /// Starts or refreshes a REGISTER usage.
    pub async fn register(&self, options: RequestOptions) -> Result<()> {
        self.roundtrip(HandleCommand::Register(options)).await
    }

    /// Removes the registration associated with this handle.
    pub async fn unregister(&self) -> Result<()> {
        self.roundtrip(HandleCommand::Unregister).await
    }

    /// Supplies credentials for the most recent 401/407 challenge.
    pub async fn authenticate(&self, credentials: AuthCredentials) -> Result<()> {
        self.roundtrip(HandleCommand::Authenticate(credentials))
            .await
    }

    /// Sends OPTIONS.
    pub async fn options(&self, options: RequestOptions) -> Result<()> {
        self.roundtrip(HandleCommand::Options(options)).await
    }

    /// Sends an RFC 3428 MESSAGE.
    pub async fn message(
        &self,
        content_type: impl Into<String>,
        body: impl Into<Bytes>,
    ) -> Result<()> {
        self.roundtrip(HandleCommand::Message {
            content_type: content_type.into(),
            body: body.into(),
        })
        .await
    }

    /// Starts an RFC 3265/6665 subscription.
    pub async fn subscribe(&self, event: impl Into<String>, expires: u32) -> Result<()> {
        self.roundtrip(HandleCommand::Subscribe {
            event: event.into(),
            expires,
        })
        .await
    }

    /// Sends NOTIFY within a server-side subscription.
    pub async fn notify(
        &self,
        state: impl Into<String>,
        content_type: impl Into<String>,
        body: impl Into<Bytes>,
    ) -> Result<()> {
        self.roundtrip(HandleCommand::Notify {
            state: state.into(),
            content_type: content_type.into(),
            body: body.into(),
        })
        .await
    }

    /// Sends an RFC 3515 REFER.
    pub async fn refer(&self, refer_to: impl Into<String>) -> Result<()> {
        self.roundtrip(HandleCommand::Refer {
            refer_to: refer_to.into(),
        })
        .await
    }

    /// Sends RFC 3903 PUBLISH. An empty body with an established SIP-ETag is
    /// encoded as removal with `Expires: 0`; otherwise it is a publication or
    /// refresh.
    pub async fn publish(&self, event: impl Into<String>, body: impl Into<Bytes>) -> Result<()> {
        self.roundtrip(HandleCommand::Publish {
            event: event.into(),
            body: body.into(),
        })
        .await
    }

    /// Sends INFO, normally within an established session.
    pub async fn info(
        &self,
        content_type: impl Into<String>,
        body: impl Into<Bytes>,
    ) -> Result<()> {
        self.roundtrip(HandleCommand::Info {
            content_type: content_type.into(),
            body: body.into(),
        })
        .await
    }
}
