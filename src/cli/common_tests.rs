use super::*;

fn security_args() -> SecurityArgs {
    SecurityArgs {
        snmp_version: "2c".to_string(),
        community: None,
        ..SecurityArgs::default()
    }
}

fn listener_security_args() -> (String, Vec<String>, UsmArgs, LocalEngineArgs) {
    (
        "2c".to_string(),
        Vec::new(),
        UsmArgs::default(),
        LocalEngineArgs::default(),
    )
}

#[test]
fn parse_cli_security_defaults_to_v2c_public() {
    let parsed = parse_cli_security(
        &security_args(),
        "",
        false,
        false,
        &LocalEngineArgs::default(),
    )
    .unwrap();
    match parsed {
        CliSecurity::Community { community, version } => {
            assert_eq!(community, "public");
            assert_eq!(version, "2c");
        }
        CliSecurity::V3 { .. } => panic!("expected community security"),
    }
}

#[test]
fn parse_cli_security_builds_v3_noauthnopriv() {
    let mut security = security_args();
    security.snmp_version = "3".to_string();
    security.usm.username = Some("alice".to_string());
    let parsed = parse_cli_security(
        &security,
        "alerts",
        false,
        false,
        &LocalEngineArgs::default(),
    )
    .unwrap();
    match parsed {
        CliSecurity::V3 {
            user,
            context_name,
            context_engine_id,
            local_engine,
        } => {
            assert_eq!(context_engine_id, None);
            assert_eq!(user.username(), "alice");
            assert_eq!(user.auth_protocol(), AuthProtocol::None);
            assert_eq!(user.priv_protocol(), PrivProtocol::None);
            assert_eq!(context_name, b"alerts");
            assert!(local_engine.is_none());
        }
        CliSecurity::Community { .. } => panic!("expected v3 security"),
    }
}

// Run environment-dependent assertions in a separate libtest process. A shared
// lock would protect these two test functions but cannot protect unrelated
// environment access inside the multithreaded test binary (including libc).
fn ran_cli_env_fixture(test: &str, vars: &[(&str, &str)]) -> bool {
    const CHILD: &str = "TRISHUL_SNMP_CLI_ENV_FIXTURE";
    let module = module_path!().split_once("::").unwrap().1;
    let test = format!("{module}::{test}");
    if std::env::var(CHILD).as_deref() == Ok(test.as_str()) {
        return false;
    }

    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &test, "--test-threads=1"])
        .env(CHILD, &test)
        .env_remove("TSNMP_AUTH")
        .env_remove("TSNMP_PRIV")
        .envs(vars.iter().copied())
        .output()
        .unwrap();
    assert!(output.status.success(), "isolated fixture {test} failed");
    // libtest exits successfully for a filter that matches zero tests. Require
    // one executed test so a future rename cannot silently skip the assertion.
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed;"),
        "isolated fixture {test} must execute exactly one passing test"
    );
    true
}

#[test]
fn parse_cli_security_builds_v3_authpriv_from_env() {
    if ran_cli_env_fixture(
        "parse_cli_security_builds_v3_authpriv_from_env",
        &[("TSNMP_AUTH", "auth-secret"), ("TSNMP_PRIV", "priv-secret")],
    ) {
        return;
    }
    let mut security = security_args();
    security.snmp_version = "3".to_string();
    security.usm.username = Some("alice".to_string());
    security.usm.auth_protocol = "sha256".to_string();
    security.usm.auth_key_env = Some("TSNMP_AUTH".to_string());
    security.usm.priv_protocol = "aes128".to_string();
    security.usm.priv_key_env = Some("TSNMP_PRIV".to_string());
    let parsed =
        parse_cli_security(&security, "", false, false, &LocalEngineArgs::default()).unwrap();
    match parsed {
        CliSecurity::V3 { user, .. } => {
            assert_eq!(user.auth_protocol(), AuthProtocol::Sha256);
            assert_eq!(
                user.auth_key(),
                &AuthKey::passphrase(b"auth-secret".to_vec())
            );
            assert_eq!(user.priv_protocol(), PrivProtocol::Aes128);
            assert_eq!(
                user.priv_key(),
                &PrivKey::passphrase(b"priv-secret".to_vec())
            );
        }
        CliSecurity::Community { .. } => panic!("expected v3 security"),
    }
}

#[test]
fn parse_cli_security_rejects_v3_with_community() {
    let mut security = security_args();
    security.snmp_version = "3".to_string();
    security.community = Some("public".to_string());
    security.usm.username = Some("alice".to_string());
    let err =
        parse_cli_security(&security, "", false, false, &LocalEngineArgs::default()).unwrap_err();
    assert_eq!(err, "--community is invalid with --snmp-version 3");
}

#[test]
fn parse_cli_security_rejects_missing_auth_key() {
    let mut security = security_args();
    security.snmp_version = "3".to_string();
    security.usm.username = Some("alice".to_string());
    security.usm.auth_protocol = "md5".to_string();
    let err =
        parse_cli_security(&security, "", false, false, &LocalEngineArgs::default()).unwrap_err();
    assert!(
        err.contains("exactly one of --auth-key or --auth-key-env"),
        "{err}"
    );
}

#[test]
fn parse_cli_security_rejects_priv_without_auth() {
    let mut security = security_args();
    security.snmp_version = "3".to_string();
    security.usm.username = Some("alice".to_string());
    security.usm.priv_protocol = "aes128".to_string();
    security.usm.priv_key = Some("secret".to_string());
    let err =
        parse_cli_security(&security, "", false, false, &LocalEngineArgs::default()).unwrap_err();
    assert_eq!(
        err,
        "--priv-protocol requires --auth-protocol to be enabled"
    );
}

#[test]
fn parse_cli_security_requires_local_engine_for_v3_trap() {
    let mut security = security_args();
    security.snmp_version = "3".to_string();
    security.usm.username = Some("alice".to_string());
    let err =
        parse_cli_security(&security, "", true, true, &LocalEngineArgs::default()).unwrap_err();
    assert!(
        err.contains("SNMPv3 trap requires --local-engine-id"),
        "{err}"
    );
}

#[test]
fn parse_cli_security_builds_v3_local_engine_for_trap() {
    let mut security = security_args();
    security.snmp_version = "3".to_string();
    security.usm.username = Some("alice".to_string());
    let local_engine = LocalEngineArgs {
        local_engine_id: Some("80:00:01:02:03".to_string()),
        local_engine_boots: Some(7),
        local_engine_time: Some(99),
    };
    let parsed = parse_cli_security(&security, "", true, true, &local_engine).unwrap();
    match parsed {
        CliSecurity::V3 { local_engine, .. } => {
            let engine = local_engine.expect("required");
            assert_eq!(engine.engine_id, vec![0x80, 0x00, 0x01, 0x02, 0x03]);
            assert_eq!(engine.engine_boots, 7);
            assert_eq!(engine.engine_time, 99);
        }
        CliSecurity::Community { .. } => panic!("expected v3 security"),
    }
}

#[test]
fn parse_cli_security_rejects_local_engine_when_not_allowed() {
    let mut security = security_args();
    security.snmp_version = "3".to_string();
    security.usm.username = Some("alice".to_string());
    let local_engine = LocalEngineArgs {
        local_engine_id: Some("8000010203".to_string()),
        local_engine_boots: Some(1),
        local_engine_time: Some(2),
    };
    let err = parse_cli_security(&security, "", false, false, &local_engine).unwrap_err();
    assert_eq!(
        err,
        "--local-engine-* options are only valid for SNMPv3 trap"
    );
}

#[test]
fn parse_cli_security_rejects_missing_env_secret() {
    if ran_cli_env_fixture("parse_cli_security_rejects_missing_env_secret", &[]) {
        return;
    }
    let mut security = security_args();
    security.snmp_version = "3".to_string();
    security.usm.username = Some("alice".to_string());
    security.usm.auth_protocol = "sha1".to_string();
    security.usm.auth_key_env = Some("TSNMP_AUTH".to_string());
    let err =
        parse_cli_security(&security, "", false, false, &LocalEngineArgs::default()).unwrap_err();
    assert_eq!(
        err,
        "Environment variable TSNMP_AUTH is not set for SNMPv3 auth credentials"
    );
}

#[test]
fn parse_cli_security_builds_v1_community() {
    let mut security = security_args();
    security.snmp_version = "1".to_string();
    security.community = Some("private".to_string());
    let parsed =
        parse_cli_security(&security, "", false, false, &LocalEngineArgs::default()).unwrap();
    match parsed {
        CliSecurity::Community { community, version } => {
            assert_eq!(community, "private");
            assert_eq!(version, "1");
        }
        CliSecurity::V3 { .. } => panic!("expected community security"),
    }
}

#[test]
fn parse_cli_security_rejects_v3_flags_with_v1() {
    let mut security = security_args();
    security.snmp_version = "1".to_string();
    security.usm.username = Some("alice".to_string());
    let err =
        parse_cli_security(&security, "", false, false, &LocalEngineArgs::default()).unwrap_err();
    assert_eq!(err, "--username is invalid with --snmp-version 1");

    let mut security = security_args();
    security.snmp_version = "1".to_string();
    let err = parse_cli_security(
        &security,
        "alerts",
        false,
        false,
        &LocalEngineArgs::default(),
    )
    .unwrap_err();
    assert_eq!(err, "--context-name is invalid with --snmp-version 1");

    let mut security = security_args();
    security.snmp_version = "1".to_string();
    let local_engine = LocalEngineArgs {
        local_engine_id: Some("8000010203".to_string()),
        local_engine_boots: Some(1),
        local_engine_time: Some(2),
    };
    let err = parse_cli_security(&security, "", false, false, &local_engine).unwrap_err();
    assert_eq!(
        err,
        "--local-engine-* options are invalid with --snmp-version 1"
    );
}

#[test]
fn parse_listener_cli_security_accepts_v1_community_listener() {
    let (version, communities, usm, local_engine) = listener_security_args();
    let parsed =
        parse_listener_cli_security(&version, &["public".to_string()], &usm, &local_engine)
            .unwrap();
    match parsed {
        ListenerCliSecurity::Community { communities } => {
            assert_eq!(communities, Some(vec!["public".to_string()]));
        }
        ListenerCliSecurity::V3 { .. } => panic!("expected community listener"),
    }
    let _ = communities;
}

#[test]
fn parse_listener_cli_security_rejects_v3_flags_with_v1() {
    let (_version, communities, mut usm, local_engine) = listener_security_args();
    usm.auth_protocol = "md5".to_string();
    let err = parse_listener_cli_security("1", &communities, &usm, &local_engine).unwrap_err();
    assert_eq!(err, "--auth-protocol is invalid with --snmp-version 1");
}

#[test]
fn parse_listener_cli_security_defaults_to_v2c() {
    let (version, communities, usm, local_engine) = listener_security_args();
    let parsed = parse_listener_cli_security(&version, &communities, &usm, &local_engine).unwrap();
    match parsed {
        ListenerCliSecurity::Community { communities } => assert!(communities.is_none()),
        ListenerCliSecurity::V3 { .. } => panic!("expected community listener"),
    }
}

#[test]
fn parse_listener_cli_security_builds_v3_listener() {
    let (_version, communities, mut usm, _local_engine) = listener_security_args();
    let _ = &mut usm;
    let local_engine = LocalEngineArgs {
        local_engine_id: Some("80:00:01:02:03".to_string()),
        local_engine_boots: Some(7),
        local_engine_time: Some(99),
    };
    usm.username = Some("alice".to_string());
    let parsed = parse_listener_cli_security("3", &communities, &usm, &local_engine).unwrap();
    match parsed {
        ListenerCliSecurity::V3 { user, local_engine } => {
            assert_eq!(user.username(), "alice");
            assert_eq!(local_engine.engine_id, vec![0x80, 0x00, 0x01, 0x02, 0x03]);
        }
        ListenerCliSecurity::Community { .. } => panic!("expected v3 listener"),
    }
}

#[test]
fn parse_listener_cli_security_requires_local_engine() {
    let usm = UsmArgs {
        username: Some("alice".to_string()),
        ..UsmArgs::default()
    };
    let err = parse_listener_cli_security("3", &[], &usm, &LocalEngineArgs::default()).unwrap_err();
    assert!(
        err.contains("SNMPv3 listener requires --local-engine-id"),
        "{err}"
    );
}

#[test]
fn parse_listener_cli_security_rejects_community_on_v3() {
    let (_version, _communities, mut usm, local_engine) = listener_security_args();
    usm.username = Some("alice".to_string());
    let err =
        parse_listener_cli_security("3", &["public".to_string()], &usm, &local_engine).unwrap_err();
    assert_eq!(err, "--community is invalid with --snmp-version 3");
}

#[test]
fn parse_decode_notification_user_builds_v3_user() {
    let usm = UsmArgs {
        username: Some("alice".to_string()),
        auth_protocol: "md5".to_string(),
        auth_key: Some("secret".to_string()),
        ..UsmArgs::default()
    };
    let user = parse_decode_notification_user("3", &usm)
        .unwrap()
        .expect("v3 user");
    assert_eq!(user.username(), "alice");
    assert_eq!(user.auth_protocol(), AuthProtocol::Md5);
    assert_eq!(user.auth_key(), &AuthKey::passphrase(b"secret".to_vec()));
}

#[test]
fn parse_decode_notification_user_rejects_v2c_with_v3_args() {
    let usm = UsmArgs {
        username: Some("alice".to_string()),
        ..UsmArgs::default()
    };
    let err = parse_decode_notification_user("2c", &usm).unwrap_err();
    assert_eq!(err, "--username is invalid with --snmp-version 2c");
}

#[test]
fn parse_decode_notification_user_defaults_to_v2c() {
    assert!(
        parse_decode_notification_user("2c", &UsmArgs::default())
            .unwrap()
            .is_none()
    );
}

fn trap_args() -> (String, Option<String>, u32, V1TrapArgs) {
    (
        "2c".to_string(),
        Some("1.3.6.1.6.3.1.1.5.3".to_string()),
        0,
        V1TrapArgs::default(),
    )
}

#[test]
fn validate_trap_version_flags_passes_v1_with_enterprise() {
    let v1 = V1TrapArgs {
        enterprise: Some("1.3.6.1.4.1.999".to_string()),
        ..V1TrapArgs::default()
    };
    validate_trap_version_flags("1", &None, 0, &v1).unwrap();
}

#[test]
fn validate_trap_version_flags_rejects_v1_without_enterprise() {
    let err = validate_trap_version_flags("1", &None, 0, &V1TrapArgs::default()).unwrap_err();
    assert_eq!(err, "--enterprise is required with --snmp-version 1");
}

#[test]
fn validate_trap_version_flags_rejects_v1_positional_target() {
    let v1 = V1TrapArgs {
        enterprise: Some("1.3.6.1.4.1.999".to_string()),
        ..V1TrapArgs::default()
    };
    let (version, notification, uptime, _) = trap_args();
    let err = validate_trap_version_flags(&version, &notification, uptime, &v1).unwrap_err();
    // v2c with --enterprise.
    assert_eq!(err, "--enterprise requires --snmp-version 1");
    // v1 with a positional target.
    let err = validate_trap_version_flags("1", &Some("1.3.6.1.6.3.1.1.5.3".to_string()), 0, &v1)
        .unwrap_err();
    assert_eq!(
        err,
        "a positional notification OID is invalid with --snmp-version 1; use --enterprise"
    );
}

#[test]
fn validate_trap_version_flags_rejects_v1_uptime() {
    let v1 = V1TrapArgs {
        enterprise: Some("1.3.6.1.4.1.999".to_string()),
        ..V1TrapArgs::default()
    };
    let err = validate_trap_version_flags("1", &None, 55, &v1).unwrap_err();
    assert_eq!(
        err,
        "--uptime is invalid with --snmp-version 1; use --timestamp"
    );
}

#[test]
fn validate_trap_version_flags_rejects_v1_flags_with_v2c() {
    for (flag, name) in [
        ("enterprise", "--enterprise"),
        ("agent_addr", "--agent-addr"),
        ("generic_trap", "--generic-trap"),
        ("specific_trap", "--specific-trap"),
        ("timestamp", "--timestamp"),
    ] {
        let mut v1 = V1TrapArgs::default();
        match flag {
            "enterprise" => v1.enterprise = Some("1".to_string()),
            "agent_addr" => v1.agent_addr = Some("0.0.0.0".to_string()),
            "generic_trap" => v1.generic_trap = Some(1),
            "specific_trap" => v1.specific_trap = Some(1),
            "timestamp" => v1.timestamp = Some(1),
            _ => unreachable!(),
        }
        let err =
            validate_trap_version_flags("2c", &Some("1.3.6.1".to_string()), 0, &v1).unwrap_err();
        assert_eq!(err, format!("{name} requires --snmp-version 1"));
    }
}

#[test]
fn validate_inform_version_passes_for_v2c_and_v3() {
    validate_inform_version("2c").unwrap();
    validate_inform_version("3").unwrap();
}

#[test]
fn validate_inform_version_rejects_v1() {
    let err = validate_inform_version("1").unwrap_err();
    assert_eq!(err, "SNMPv1 has no inform operations — use trap");
}

#[test]
fn parse_notification_varbinds_empty_returns_empty() {
    assert!(parse_notification_varbinds(&[], None).unwrap().is_empty());
}

#[test]
fn parse_notification_varbind_rejects_invalid_shape() {
    let err = parse_notification_varbind("IF-MIB::ifDescr.1", None).unwrap_err();
    assert!(err.contains("OID=TYPE:VALUE"), "{err}");
    let err = parse_notification_varbind("=int:1", None).unwrap_err();
    assert!(err.contains("OID=TYPE:VALUE"), "{err}");
}

#[test]
fn parse_snmp_value_supports_expected_types() {
    assert_eq!(parse_snmp_value("null", None).unwrap(), SnmpValue::Null);
    assert_eq!(
        parse_snmp_value("integer:-7", None).unwrap(),
        SnmpValue::Integer(-7)
    );
    assert_eq!(
        parse_snmp_value("string:eth0", None).unwrap(),
        SnmpValue::OctetString(b"eth0".to_vec())
    );
    assert_eq!(
        parse_snmp_value("hex:61:62-63 64", None).unwrap(),
        SnmpValue::OctetString(b"abcd".to_vec())
    );
    assert_eq!(
        parse_snmp_value("ip-address:192.0.2.1", None).unwrap(),
        SnmpValue::IpAddress("192.0.2.1".parse().unwrap())
    );
    assert_eq!(
        parse_snmp_value("counter32:7", None).unwrap(),
        SnmpValue::Counter32(7)
    );
    assert_eq!(
        parse_snmp_value("gauge32:8", None).unwrap(),
        SnmpValue::Gauge32(8)
    );
    assert_eq!(
        parse_snmp_value("timeticks:9", None).unwrap(),
        SnmpValue::TimeTicks(9)
    );
    assert_eq!(
        parse_snmp_value("opaque:aa bb", None).unwrap(),
        SnmpValue::Opaque(vec![0xaa, 0xbb])
    );
    assert_eq!(
        parse_snmp_value("counter64:10", None).unwrap(),
        SnmpValue::Counter64(10)
    );
    assert_eq!(
        parse_snmp_value("oid:1.3.6.1.2.1", None).unwrap(),
        SnmpValue::ObjectIdentifier(Box::new(Oid::from_arcs(&[1, 3, 6, 1, 2, 1]).unwrap()))
    );
}

#[test]
fn parse_snmp_value_rejects_invalid_forms() {
    let err = parse_snmp_value(":7", None).unwrap_err();
    assert!(err.contains("Value type cannot be empty"), "{err}");
    let err = parse_snmp_value("null:1", None).unwrap_err();
    assert!(
        err.contains("null values must not include a payload"),
        "{err}"
    );
    let err = parse_snmp_value("integer", None).unwrap_err();
    assert!(err.contains("TYPE:VALUE"), "{err}");
    let err = parse_snmp_value("unknown:1", None).unwrap_err();
    assert!(err.contains("Unsupported value type"), "{err}");
    let err = parse_snmp_value("integer:nope", None).unwrap_err();
    assert!(err.contains("Invalid integer value"), "{err}");
    let err = parse_snmp_value("counter32:-1", None).unwrap_err();
    assert!(err.contains("counter32 cannot be negative"), "{err}");
    let err = parse_snmp_value("opaque:zz", None).unwrap_err();
    assert!(err.contains("Invalid hex payload"), "{err}");
    let err = parse_snmp_value("oid:IF-MIB::ifDescr.1", None).unwrap_err();
    assert!(err.contains("Symbolic OID requires --bundle"), "{err}");
}

#[test]
fn parse_hex_bytes_rejects_odd_and_invalid_payloads() {
    let err = parse_hex_bytes("abc").unwrap_err();
    assert!(err.contains("even number of digits"), "{err}");
    let err = parse_hex_bytes("zz").unwrap_err();
    assert!(err.contains("Invalid hex payload"), "{err}");
    assert_eq!(parse_hex_bytes("0x616263"), Ok(b"abc".to_vec()));
    assert_eq!(parse_hex_bytes("61 62:63-64"), Ok(b"abcd".to_vec()));
}

#[test]
fn parse_cli_security_supports_sha2_auth_choices() {
    for (choice, protocol) in [
        ("sha224", AuthProtocol::Sha224),
        ("sha384", AuthProtocol::Sha384),
        ("sha512", AuthProtocol::Sha512),
    ] {
        let mut security = security_args();
        security.snmp_version = "3".to_string();
        security.usm.username = Some("alice".to_string());
        security.usm.auth_protocol = choice.to_string();
        security.usm.auth_key = Some("secret".to_string());
        let parsed =
            parse_cli_security(&security, "", false, false, &LocalEngineArgs::default()).unwrap();
        match parsed {
            CliSecurity::V3 { user, .. } => assert_eq!(user.auth_protocol(), protocol),
            CliSecurity::Community { .. } => panic!("expected v3 security"),
        }
    }
}

#[test]
fn parse_cli_security_supports_reeder_priv_choices() {
    for (choice, protocol) in [
        ("aes192", PrivProtocol::Aes192),
        ("aes256", PrivProtocol::Aes256),
        ("3des-ede", PrivProtocol::Des3Ede),
    ] {
        let mut security = security_args();
        security.snmp_version = "3".to_string();
        security.usm.username = Some("alice".to_string());
        security.usm.auth_protocol = "md5".to_string();
        security.usm.auth_key = Some("secret".to_string());
        security.usm.priv_protocol = choice.to_string();
        security.usm.priv_key = Some("priv-secret".to_string());
        let parsed =
            parse_cli_security(&security, "", false, false, &LocalEngineArgs::default()).unwrap();
        match parsed {
            CliSecurity::V3 { user, .. } => assert_eq!(user.priv_protocol(), protocol),
            CliSecurity::Community { .. } => panic!("expected v3 security"),
        }
    }
}

#[test]
fn parse_cli_security_rejects_des_priv_at_cli_level() {
    let mut security = security_args();
    security.snmp_version = "3".to_string();
    security.usm.username = Some("alice".to_string());
    security.usm.auth_protocol = "md5".to_string();
    security.usm.auth_key = Some("secret".to_string());
    security.usm.priv_protocol = "des".to_string();
    security.usm.priv_key = Some("priv-secret".to_string());
    let err =
        parse_cli_security(&security, "", false, false, &LocalEngineArgs::default()).unwrap_err();
    assert!(err.contains("DES-CBC privacy is unavailable"), "{err}");
}

#[test]
fn parse_cli_security_rejects_both_inline_and_env_secret() {
    let mut security = security_args();
    security.snmp_version = "3".to_string();
    security.usm.username = Some("alice".to_string());
    security.usm.auth_protocol = "md5".to_string();
    security.usm.auth_key = Some("inline".to_string());
    security.usm.auth_key_env = Some("TSNMP_AUTH".to_string());
    let err =
        parse_cli_security(&security, "", false, false, &LocalEngineArgs::default()).unwrap_err();
    assert_eq!(err, "Use only one of --auth-key or --auth-key-env");
}

#[test]
fn parse_local_engine_rejects_negative_fields() {
    let mut security = security_args();
    security.snmp_version = "3".to_string();
    security.usm.username = Some("alice".to_string());
    let local_engine = LocalEngineArgs {
        local_engine_id: Some("8000010203".to_string()),
        local_engine_boots: Some(-1),
        local_engine_time: Some(2),
    };
    let err = parse_cli_security(&security, "", true, true, &local_engine).unwrap_err();
    assert_eq!(err, "--local-engine-boots cannot be negative");

    let local_engine = LocalEngineArgs {
        local_engine_id: Some("8000010203".to_string()),
        local_engine_boots: Some(1),
        local_engine_time: Some(-2),
    };
    let err = parse_cli_security(&security, "", true, true, &local_engine).unwrap_err();
    assert_eq!(err, "--local-engine-time cannot be negative");
}

#[test]
fn cli_security_debug_redacts_secrets_and_validates_hex_and_engine_bounds() {
    let sec = SecurityArgs {
        snmp_version: "2c".to_string(),
        community: Some("secret-comm".to_string()),
        usm: UsmArgs {
            username: Some("alice".to_string()),
            auth_key: Some("secret-auth".to_string()),
            priv_key: Some("secret-priv".to_string()),
            ..UsmArgs::default()
        },
    };
    let dbg = format!("{sec:?}");
    assert!(!dbg.contains("secret-comm"));
    assert!(!dbg.contains("secret-auth"));
    assert!(!dbg.contains("secret-priv"));

    assert!(parse_hex_bytes("éé").is_err());

    let too_big = LocalEngineArgs {
        local_engine_id: Some("80001f8804".to_string()),
        local_engine_boots: Some(i64::from(i32::MAX) + 1),
        local_engine_time: Some(0),
    };
    assert!(parse_local_engine(&too_big, true, true, "listener").is_err());
}

#[test]
fn parse_cli_security_parses_v3_context_engine_id_and_rejects_on_v2c() {
    let mut security = SecurityArgs {
        snmp_version: "3".to_string(),
        ..Default::default()
    };
    security.usm.username = Some("proxy_user".to_string());

    let parsed = parse_cli_security_with_context_engine_id(
        &security,
        "vlan10",
        Some("0x80001f88017f000001"),
        false,
        false,
        &LocalEngineArgs::default(),
    )
    .unwrap();
    match parsed {
        CliSecurity::V3 {
            context_name,
            context_engine_id,
            ..
        } => {
            assert_eq!(context_name, b"vlan10");
            assert_eq!(
                context_engine_id,
                Some(vec![0x80, 0x00, 0x1f, 0x88, 0x01, 0x7f, 0x00, 0x00, 0x01])
            );
        }
        CliSecurity::Community { .. } => panic!("expected V3 security"),
    }

    let v2c = SecurityArgs::default();
    let err = parse_cli_security_with_context_engine_id(
        &v2c,
        "",
        Some("80001f8801"),
        false,
        false,
        &LocalEngineArgs::default(),
    )
    .unwrap_err();
    assert!(err.contains("--context-engine-id is invalid with --snmp-version 2c"));
}
