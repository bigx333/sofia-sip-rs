//! Ported timestamp vectors from upstream `torture_su_time.c`.

use std::cmp::Ordering;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sofia_su::time::{
    su_duration, su_ntp_fraq, su_ntp_hi, su_ntp_hilo, su_ntp_lo, su_ntp_mw, su_time_add,
    su_time_cmp, su_time_dadd, su_time_diff, su_time_ms, su_time_print, NtpTime, SuTime,
    SU_DURATION_MAX, SU_TIME_EPOCH,
};

#[test]
fn ntp_unix_epoch_vector_matches_upstream() {
    // Exact vector from torture_su_time.c:test1().  The time is the Unix
    // epoch plus half a second; in Sofia/NTP time the whole seconds field
    // is SU_TIME_EPOCH.
    let su = SuTime {
        tv_sec: SU_TIME_EPOCH,
        tv_usec: 500_000,
    };
    let system = su.to_system_time().unwrap();
    let ntp = NtpTime::from_system_time(system).unwrap().raw();

    let ntp_hi = SU_TIME_EPOCH as u32;
    let ntp_lo = ((500_000_u64) << 32) / 1_000_000;
    let ntp_mw = (ntp_hi << 16) | ((ntp_lo as u32) >> 16);

    assert_eq!(su_ntp_hi(ntp), ntp_hi);
    assert_eq!(su_ntp_lo(ntp), ntp_lo as u32);
    assert_eq!(su_ntp_mw(ntp), ntp_mw);
    assert_eq!(su_ntp_fraq(su), ntp_mw);
    assert_eq!(ntp, su_ntp_hilo(ntp_hi, ntp_lo as u32));
}

#[test]
fn ntp_zero_fraction_vector_matches_upstream() {
    let su = SuTime {
        tv_sec: SU_TIME_EPOCH,
        tv_usec: 0,
    };
    let ntp = NtpTime::from_system_time(su.to_system_time().unwrap())
        .unwrap()
        .raw();
    let hi = SU_TIME_EPOCH as u32;

    assert_eq!(su_ntp_hi(ntp), hi);
    assert_eq!(su_ntp_lo(ntp), 0);
    assert_eq!(su_ntp_mw(ntp), (hi & 0xffff) << 16);
    assert_eq!(su_ntp_fraq(su), su_ntp_mw(ntp));
}

#[test]
fn ntp_nanosecond_rounding_sweep_matches_upstream_formula() {
    // Representative stride used by upstream when expensive tests are off
    // (the upstream loop itself uses increment 3019).
    for nanos in (1..=2 * 1_000_000_000_u64).step_by(3_019) {
        let ntp = NtpTime::from_unix_duration(Duration::from_nanos(nanos)).raw();
        let seconds = nanos / 1_000_000_000 + SU_TIME_EPOCH;
        let fraction = (((nanos % 1_000_000_000) << 32) + 500_000_000) / 1_000_000_000;
        assert_eq!(ntp, (seconds << 32) | fraction, "nanos={nanos}");
    }
}

#[test]
fn system_time_and_duration_conversions_round_trip() {
    let cases = [
        (SU_TIME_EPOCH, 0),
        (SU_TIME_EPOCH, 1),
        (SU_TIME_EPOCH, 999_999),
        (SU_TIME_EPOCH + 86_400, 123_456),
        // 1901-01-01: after the Sofia epoch but before the Unix epoch.
        (31_536_000, 250_000),
    ];

    for (seconds, micros) in cases {
        let su = SuTime {
            tv_sec: seconds,
            tv_usec: micros,
        };
        let system = su.to_system_time().unwrap();
        assert_eq!(SuTime::from_system_time(system).unwrap(), su);

        if seconds >= SU_TIME_EPOCH {
            let duration = su.to_unix_duration().unwrap();
            assert_eq!(SuTime::from_unix_duration(duration).unwrap(), su);
        }
    }
}

#[test]
fn pre_unix_system_time_is_representable() {
    let one_second_before_unix = UNIX_EPOCH - Duration::from_secs(1);
    let su = SuTime::from_system_time(one_second_before_unix).unwrap();
    assert_eq!(su.tv_sec, SU_TIME_EPOCH - 1);
    assert_eq!(su.tv_usec, 0);
    assert_eq!(su.to_system_time().unwrap(), one_second_before_unix);
    assert!(su.to_unix_duration().is_err());
}

#[test]
fn pre_1900_system_time_is_rejected() {
    let before_epoch = UNIX_EPOCH - Duration::from_secs(SU_TIME_EPOCH + 1);
    assert!(SuTime::from_system_time(before_epoch).is_err());
    assert!(NtpTime::from_system_time(before_epoch).is_err());
}

#[test]
fn ntp_seconds_wrap_at_era_boundary_like_upstream() {
    // At exactly 2^32 seconds since 1900, the low 32-bit NTP seconds field
    // wraps to zero.  Upstream forms the raw 64-bit value by shifting in a
    // fixed-width integer, so this wrap is intentional NTP era behavior.
    let era_seconds = (1_u64 << 32) - SU_TIME_EPOCH;
    let ntp = NtpTime::from_unix_duration(Duration::from_secs(era_seconds));
    assert_eq!(ntp.hi(), 0);
    assert_eq!(ntp.lo(), 0);
}

#[test]
fn ntp_time_accessors_and_conversion() {
    let ntp = NtpTime::from_hilo(0x1234_5678, 0x9abc_def0);
    assert_eq!(ntp.hi(), 0x1234_5678);
    assert_eq!(ntp.lo(), 0x9abc_def0);
    assert_eq!(ntp.middle(), 0x5678_9abc);
    assert_eq!(ntp.seconds(), 0x1234_5678);
    assert_eq!(ntp.fraction(), 0x9abc_def0);
    assert_eq!(ntp.raw(), 0x1234_5678_9abc_def0);

    // An exact half-second fraction survives conversion to SystemTime at
    // nanosecond precision.
    let half = NtpTime::from_hilo(SU_TIME_EPOCH as u32 + 2, 0x8000_0000);
    let system = half.to_system_time().unwrap();
    assert_eq!(
        system.duration_since(UNIX_EPOCH).unwrap(),
        Duration::new(2, 500_000_000)
    );
}

#[test]
fn comparison_extremes_match_upstream_test3() {
    let max = SuTime {
        tv_sec: u64::MAX,
        tv_usec: u32::MAX,
    };
    let zero = SuTime::ZERO;
    let almost_max = SuTime {
        tv_sec: u64::MAX,
        tv_usec: u32::MAX - 1,
    };

    // SuTime::new normalizes excess microseconds, so construct the raw
    // upstream extremes directly here.
    assert_eq!(su_time_cmp(max, zero), Ordering::Greater);
    assert_eq!(su_time_cmp(max, max), Ordering::Equal);
    assert_eq!(su_time_cmp(zero, max), Ordering::Less);
    assert_eq!(su_time_cmp(max, almost_max), Ordering::Greater);
    assert_eq!(su_time_cmp(almost_max, almost_max), Ordering::Equal);
    assert_eq!(su_time_cmp(almost_max, max), Ordering::Less);
}

#[test]
fn time_arithmetic_matches_upstream_semantics() {
    let a = SuTime {
        tv_sec: 10,
        tv_usec: 600_000,
    };
    let b = SuTime {
        tv_sec: 9,
        tv_usec: 400_000,
    };
    assert_eq!(su_time_diff(a, b), 1.2);
    assert_eq!(su_time_diff(b, a), -1.2);
    assert_eq!(su_duration(a, b), 1_200);
    assert_eq!(su_duration(b, a), -1_200);

    assert_eq!(
        su_time_add(a, 750),
        SuTime {
            tv_sec: 11,
            tv_usec: 350_000,
        }
    );
    assert_eq!(
        su_time_add(a, -1_000),
        SuTime {
            tv_sec: 9,
            tv_usec: 600_000,
        }
    );
    assert_eq!(
        su_time_dadd(a, 0.75),
        SuTime {
            tv_sec: 11,
            tv_usec: 350_000,
        }
    );
    assert_eq!(
        su_time_dadd(a, -1.0),
        SuTime {
            tv_sec: 9,
            tv_usec: 600_000,
        }
    );
    assert_eq!(
        SuTime::new(1, 1_500_000),
        SuTime {
            tv_sec: 2,
            tv_usec: 500_000,
        }
    );

    let far_future = SuTime {
        tv_sec: (SU_DURATION_MAX as u64) * 2,
        tv_usec: 0,
    };
    assert_eq!(su_duration(far_future, SuTime::ZERO), SU_DURATION_MAX);
    assert_eq!(su_duration(SuTime::ZERO, far_future), -SU_DURATION_MAX);
}

#[test]
fn formatting_and_milliseconds() {
    let time = SuTime {
        tv_sec: 123,
        tv_usec: 42,
    };
    assert_eq!(su_time_print(time), "123.000042");
    assert_eq!(su_time_ms(time), 123_000);

    let rounded = SuTime {
        tv_sec: 123,
        tv_usec: 500,
    };
    assert_eq!(su_time_ms(rounded), 123_001);
}

#[test]
fn current_time_is_sane() {
    let now = SuTime::now();
    assert!(now.tv_sec >= SU_TIME_EPOCH);
    assert!(now.tv_usec < 1_000_000);

    let ntp = NtpTime::now();
    let unix_now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    // NTP hi is a wrapping 32-bit seconds counter.  Compare modulo that
    // width so this test remains correct after the 2036 era boundary.
    let expected_hi = ((unix_now.as_secs() + SU_TIME_EPOCH) & u64::from(u32::MAX)) as u32;
    assert!(expected_hi.wrapping_sub(ntp.hi()) <= 1);
}
