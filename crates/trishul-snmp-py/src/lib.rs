//! PyO3 Python bindings (`trishul_snmp_rust`) for `trishul-snmp`.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use pyo3::exceptions::{PyRuntimeError, PyTimeoutError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};
use trishul_snmp::codec::message::{SnmpMessage, SnmpVersion, decode_message, encode_message};
use trishul_snmp::codec::pdu::{Pdu, StandardPduKind};
use trishul_snmp::error::TransportError;
use trishul_snmp::security::SecurityModel;
use trishul_snmp::security::community::CommunityModel;
use trishul_snmp::session::SnmpSession;
use trishul_snmp::time::SystemRng;
use trishul_snmp::transport::dispatcher::RequestDispatcher;
use trishul_snmp::transport::shared::SharedUdpTransport;
use trishul_snmp::transport::udp::UdpTransport;
use trishul_snmp::{
    AuthKey, AuthProtocol, Error, Manager, Oid, PrivKey, PrivProtocol, SnmpValue, UsmUser,
    V2cConfig, V3Config, VarBind, WalkOptions,
};

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("failed to initialize Tokio runtime")
    })
}

fn map_snmp_error(err: Error) -> PyErr {
    match err {
        Error::Timeout { .. } | Error::Transport(TransportError::Timeout) => {
            PyTimeoutError::new_err(err.to_string())
        }
        Error::InvalidInput(_) | Error::Translation(_) => PyValueError::new_err(err.to_string()),
        other => PyRuntimeError::new_err(other.to_string()),
    }
}

fn duration_from_secs(secs: f64) -> PyResult<Duration> {
    if !secs.is_finite() || secs <= 0.0 {
        return Err(PyValueError::new_err(
            "timeout must be a positive finite number of seconds",
        ));
    }
    Ok(Duration::from_secs_f64(secs))
}

fn snmp_value_to_py(py: Python<'_>, val: &SnmpValue) -> PyResult<PyObject> {
    Ok(match val {
        SnmpValue::Integer(v) => v.into_pyobject(py)?.into_any().unbind(),
        SnmpValue::OctetString(b) | SnmpValue::Opaque(b) => PyBytes::new(py, b).into_any().unbind(),
        SnmpValue::Null
        | SnmpValue::NoSuchObject
        | SnmpValue::NoSuchInstance
        | SnmpValue::EndOfMibView => py.None(),
        SnmpValue::ObjectIdentifier(oid) => oid.display().into_pyobject(py)?.into_any().unbind(),
        SnmpValue::IpAddress(ip) => ip.to_string().into_pyobject(py)?.into_any().unbind(),
        SnmpValue::Counter32(v) | SnmpValue::Gauge32(v) | SnmpValue::TimeTicks(v) => {
            v.into_pyobject(py)?.into_any().unbind()
        }
        SnmpValue::Counter64(v) => v.into_pyobject(py)?.into_any().unbind(),
    })
}

fn varbind_to_py(py: Python<'_>, vb: &VarBind) -> PyResult<(String, PyObject)> {
    Ok((vb.oid.display(), snmp_value_to_py(py, &vb.value)?))
}

fn varbinds_to_py(py: Python<'_>, vbs: &[VarBind]) -> PyResult<Vec<(String, PyObject)>> {
    let mut out = Vec::with_capacity(vbs.len());
    for vb in vbs {
        out.push(varbind_to_py(py, vb)?);
    }
    Ok(out)
}

fn parse_auth_protocol(name: &str) -> PyResult<AuthProtocol> {
    match name.trim().to_ascii_lowercase().as_str() {
        "" | "none" => Ok(AuthProtocol::None),
        "md5" => Ok(AuthProtocol::Md5),
        "sha" | "sha1" | "sha-1" => Ok(AuthProtocol::Sha1),
        "sha224" | "sha-224" => Ok(AuthProtocol::Sha224),
        "sha256" | "sha-256" => Ok(AuthProtocol::Sha256),
        "sha384" | "sha-384" => Ok(AuthProtocol::Sha384),
        "sha512" | "sha-512" => Ok(AuthProtocol::Sha512),
        other => Err(PyValueError::new_err(format!(
            "unsupported auth_protocol '{other}' (expected none, md5, sha1, sha224, sha256, sha384, sha512)"
        ))),
    }
}

fn parse_priv_protocol(name: &str) -> PyResult<PrivProtocol> {
    match name.trim().to_ascii_lowercase().as_str() {
        "" | "none" => Ok(PrivProtocol::None),
        "aes" | "aes128" | "aes-128" => Ok(PrivProtocol::Aes128),
        "aes192" | "aes-192" => Ok(PrivProtocol::Aes192),
        "aes256" | "aes-256" => Ok(PrivProtocol::Aes256),
        "3des" | "des3ede" | "3des-ede" => Ok(PrivProtocol::Des3Ede),
        other => Err(PyValueError::new_err(format!(
            "unsupported priv_protocol '{other}' (expected none, aes128, aes192, aes256, 3des)"
        ))),
    }
}

async fn manager_get_many(manager: Arc<Manager>, oids: Vec<String>) -> Result<Vec<VarBind>, Error> {
    let mut handles = Vec::with_capacity(oids.len());
    for oid in oids {
        let mgr = Arc::clone(&manager);
        handles.push(tokio::spawn(async move { mgr.get_one(oid).await }));
    }
    let mut results = Vec::with_capacity(handles.len());
    for handle in handles {
        let vb = handle
            .await
            .map_err(|e| Error::InvalidInput(format!("concurrent task join failure: {e}")))??;
        results.push(vb);
    }
    Ok(results)
}

/// Parses a dotted OID string (for example `"1.3.6.1.2.1.1.1.0"`) into its integer arcs.
#[pyfunction]
fn parse_oid(oid: &str) -> PyResult<Vec<u32>> {
    let parsed = Oid::parse(oid).map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(parsed.arcs().to_vec())
}

/// Formats a sequence of integer OID arcs into a dotted OID string.
#[pyfunction]
fn format_oid(arcs: Vec<u32>) -> PyResult<String> {
    let oid = Oid::from_arcs(&arcs).map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(oid.display())
}

/// Encodes an SNMPv2c `GetRequest` message into BER wire bytes.
#[pyfunction]
fn encode_v2c_get(
    py: Python<'_>,
    community: &[u8],
    request_id: i32,
    oids: Vec<String>,
) -> PyResult<Py<PyBytes>> {
    if oids.is_empty() {
        return Err(PyValueError::new_err("oids must not be empty"));
    }
    let community_owned = community.to_vec();
    let encoded = py
        .allow_threads(move || {
            let mut varbinds = Vec::with_capacity(oids.len());
            for oid_str in &oids {
                let oid = Oid::parse(oid_str).map_err(|e| Error::InvalidInput(e.to_string()))?;
                varbinds.push(VarBind::new(oid, SnmpValue::Null));
            }
            let msg = SnmpMessage {
                version: SnmpVersion::V2c,
                community: community_owned,
                pdu: Pdu::Standard {
                    kind: StandardPduKind::GetRequest,
                    request_id,
                    error_status: 0,
                    error_index: 0,
                    varbinds,
                },
            };
            encode_message(&msg).map_err(Error::from)
        })
        .map_err(map_snmp_error)?;
    Ok(PyBytes::new(py, &encoded).unbind())
}

/// Decodes a BER-encoded SNMPv1/v2c message into a Python dictionary.
#[pyfunction]
fn decode_v2c(py: Python<'_>, data: &[u8]) -> PyResult<Py<PyDict>> {
    let raw = data.to_vec();
    let msg = py
        .allow_threads(move || decode_message(&raw).map_err(Error::from))
        .map_err(map_snmp_error)?;

    let dict = PyDict::new(py);
    let version = match msg.version {
        SnmpVersion::V1 => "v1",
        SnmpVersion::V2c => "v2c",
        SnmpVersion::V3 => "v3",
    };
    dict.set_item("version", version)?;
    dict.set_item("community", PyBytes::new(py, &msg.community))?;

    match &msg.pdu {
        Pdu::Standard {
            kind,
            request_id,
            error_status,
            error_index,
            varbinds,
        } => {
            let pdu_type = match kind {
                StandardPduKind::GetRequest => "get",
                StandardPduKind::GetNextRequest => "get_next",
                StandardPduKind::Response => "response",
                StandardPduKind::SetRequest => "set",
                StandardPduKind::InformRequest => "inform",
                StandardPduKind::SnmpV2Trap => "trap_v2",
                StandardPduKind::Report => "report",
            };
            dict.set_item("pdu_type", pdu_type)?;
            dict.set_item("request_id", *request_id)?;
            dict.set_item("error_status", *error_status)?;
            dict.set_item("error_index", *error_index)?;
            dict.set_item("varbinds", varbinds_to_py(py, varbinds)?)?;
        }
        Pdu::Bulk {
            request_id,
            non_repeaters,
            max_repetitions,
            varbinds,
        } => {
            dict.set_item("pdu_type", "get_bulk")?;
            dict.set_item("request_id", *request_id)?;
            dict.set_item("error_status", *non_repeaters)?;
            dict.set_item("error_index", *max_repetitions)?;
            dict.set_item("varbinds", varbinds_to_py(py, varbinds)?)?;
        }
        Pdu::V1Trap { varbinds, .. } => {
            dict.set_item("pdu_type", "trap_v1")?;
            dict.set_item("request_id", 0i32)?;
            dict.set_item("error_status", 0i32)?;
            dict.set_item("error_index", 0i32)?;
            dict.set_item("varbinds", varbinds_to_py(py, varbinds)?)?;
        }
    }

    Ok(dict.unbind())
}

/// Native Rust SNMPv2c client backed by a shared Tokio runtime.
#[pyclass]
struct V2cClient {
    manager: Arc<Manager>,
}

#[pymethods]
impl V2cClient {
    #[new]
    #[pyo3(signature = (host, port=161, community="public", timeout=2.0, retries=2))]
    fn new(
        py: Python<'_>,
        host: String,
        port: u16,
        community: &str,
        timeout: f64,
        retries: u32,
    ) -> PyResult<Self> {
        let timeout_dur = duration_from_secs(timeout)?;
        let cfg = V2cConfig::new(host, community)
            .with_port(port)
            .with_timeout(timeout_dur)
            .with_retries(retries);
        let manager = py
            .allow_threads(|| runtime().block_on(Manager::connect_v2c(cfg)))
            .map_err(map_snmp_error)?;
        Ok(Self {
            manager: Arc::new(manager),
        })
    }

    /// Issues an SNMPv2c GET for a single OID and returns `(oid, value)`.
    fn get(&self, py: Python<'_>, oid: String) -> PyResult<(String, PyObject)> {
        let mgr = Arc::clone(&self.manager);
        let vb = py
            .allow_threads(move || runtime().block_on(mgr.get_one(oid)))
            .map_err(map_snmp_error)?;
        varbind_to_py(py, &vb)
    }

    /// Issues parallel SNMPv2c GET requests in Tokio for all `oids`, preserving input order.
    fn get_many(&self, py: Python<'_>, oids: Vec<String>) -> PyResult<Vec<(String, PyObject)>> {
        if oids.is_empty() {
            return Ok(Vec::new());
        }
        let mgr = Arc::clone(&self.manager);
        let vbs = py
            .allow_threads(move || runtime().block_on(manager_get_many(mgr, oids)))
            .map_err(map_snmp_error)?;
        varbinds_to_py(py, &vbs)
    }

    /// Walks the subtree rooted at `root_oid` using `GetNextRequest`.
    fn walk(&self, py: Python<'_>, root_oid: String) -> PyResult<Vec<(String, PyObject)>> {
        let mgr = Arc::clone(&self.manager);
        let opts = WalkOptions::default().with_bulk(false);
        let vbs = py
            .allow_threads(move || runtime().block_on(mgr.walk(root_oid, opts)))
            .map_err(map_snmp_error)?;
        varbinds_to_py(py, &vbs)
    }

    /// Walks the subtree rooted at `root_oid` using `GetBulkRequest`.
    #[pyo3(signature = (root_oid, max_repetitions=25))]
    fn bulkwalk(
        &self,
        py: Python<'_>,
        root_oid: String,
        max_repetitions: u32,
    ) -> PyResult<Vec<(String, PyObject)>> {
        if max_repetitions == 0 {
            return Err(PyValueError::new_err(
                "max_repetitions must be greater than 0",
            ));
        }
        let mgr = Arc::clone(&self.manager);
        let opts = WalkOptions::default()
            .with_bulk(true)
            .with_max_repetitions(max_repetitions);
        let vbs = py
            .allow_threads(move || runtime().block_on(mgr.bulkwalk(root_oid, opts)))
            .map_err(map_snmp_error)?;
        varbinds_to_py(py, &vbs)
    }
}

/// Native Rust SNMPv3-USM client backed by a shared Tokio runtime.
#[pyclass]
struct V3Client {
    manager: Arc<Manager>,
}

#[pymethods]
impl V3Client {
    #[new]
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (host, port=161, username="", auth_protocol="none", auth_key=None, priv_protocol="none", priv_key=None, timeout=2.0, retries=2))]
    fn new(
        py: Python<'_>,
        host: String,
        port: u16,
        username: &str,
        auth_protocol: &str,
        auth_key: Option<String>,
        priv_protocol: &str,
        priv_key: Option<String>,
        timeout: f64,
        retries: u32,
    ) -> PyResult<Self> {
        if username.is_empty() {
            return Err(PyValueError::new_err("username must not be empty"));
        }
        let timeout_dur = duration_from_secs(timeout)?;
        let auth_proto = parse_auth_protocol(auth_protocol)?;
        let priv_proto = parse_priv_protocol(priv_protocol)?;
        let user = UsmUser::new(
            username.to_string(),
            auth_proto,
            AuthKey::passphrase(auth_key.unwrap_or_default().into_bytes()),
            priv_proto,
            PrivKey::passphrase(priv_key.unwrap_or_default().into_bytes()),
        )
        .map_err(map_snmp_error)?;

        let cfg = V3Config::new(host, user)
            .with_port(port)
            .with_timeout(timeout_dur)
            .with_retries(retries);
        let manager = py
            .allow_threads(|| runtime().block_on(Manager::connect_v3(cfg)))
            .map_err(map_snmp_error)?;
        Ok(Self {
            manager: Arc::new(manager),
        })
    }

    /// Issues an SNMPv3 GET for a single OID and returns `(oid, value)`.
    fn get(&self, py: Python<'_>, oid: String) -> PyResult<(String, PyObject)> {
        let mgr = Arc::clone(&self.manager);
        let vb = py
            .allow_threads(move || runtime().block_on(mgr.get_one(oid)))
            .map_err(map_snmp_error)?;
        varbind_to_py(py, &vb)
    }

    /// Issues parallel SNMPv3 GET requests in Tokio for all `oids`, preserving input order.
    fn get_many(&self, py: Python<'_>, oids: Vec<String>) -> PyResult<Vec<(String, PyObject)>> {
        if oids.is_empty() {
            return Ok(Vec::new());
        }
        let mgr = Arc::clone(&self.manager);
        let vbs = py
            .allow_threads(move || runtime().block_on(manager_get_many(mgr, oids)))
            .map_err(map_snmp_error)?;
        varbinds_to_py(py, &vbs)
    }

    /// Walks the subtree rooted at `root_oid` using `GetNextRequest`.
    fn walk(&self, py: Python<'_>, root_oid: String) -> PyResult<Vec<(String, PyObject)>> {
        let mgr = Arc::clone(&self.manager);
        let opts = WalkOptions::default().with_bulk(false);
        let vbs = py
            .allow_threads(move || runtime().block_on(mgr.walk(root_oid, opts)))
            .map_err(map_snmp_error)?;
        varbinds_to_py(py, &vbs)
    }

    /// Walks the subtree rooted at `root_oid` using `GetBulkRequest`.
    #[pyo3(signature = (root_oid, max_repetitions=25))]
    fn bulkwalk(
        &self,
        py: Python<'_>,
        root_oid: String,
        max_repetitions: u32,
    ) -> PyResult<Vec<(String, PyObject)>> {
        if max_repetitions == 0 {
            return Err(PyValueError::new_err(
                "max_repetitions must be greater than 0",
            ));
        }
        let mgr = Arc::clone(&self.manager);
        let opts = WalkOptions::default()
            .with_bulk(true)
            .with_max_repetitions(max_repetitions);
        let vbs = py
            .allow_threads(move || runtime().block_on(mgr.bulkwalk(root_oid, opts)))
            .map_err(map_snmp_error)?;
        varbinds_to_py(py, &vbs)
    }
}

/// Shared-socket multi-target SNMPv2c fleet poller backed by `SharedUdpTransport`.
#[pyclass]
struct SharedPoller {
    shared: Arc<SharedUdpTransport>,
    timeout: Duration,
    retries: u32,
}

#[pymethods]
impl SharedPoller {
    #[new]
    #[pyo3(signature = (timeout=2.0, retries=2))]
    fn new(py: Python<'_>, timeout: f64, retries: u32) -> PyResult<Self> {
        let timeout_dur = duration_from_secs(timeout)?;
        let bind_addr: SocketAddr = "0.0.0.0:0"
            .parse()
            .expect("static IPv4 wildcard socket address is valid");
        let shared = py
            .allow_threads(|| runtime().block_on(SharedUdpTransport::bind(bind_addr)))
            .map_err(|e| map_snmp_error(Error::from(e)))?;
        Ok(Self {
            shared,
            timeout: timeout_dur,
            retries,
        })
    }

    /// Polls `(host, port, community, oid)` targets concurrently over a single shared UDP socket.
    fn poll_v2c(
        &self,
        py: Python<'_>,
        targets: Vec<(String, u16, String, String)>,
    ) -> PyResult<Vec<(String, PyObject)>> {
        if targets.is_empty() {
            return Ok(Vec::new());
        }
        let shared = Arc::clone(&self.shared);
        let timeout = self.timeout;
        let retries = self.retries;

        let vbs = py
            .allow_threads(move || {
                runtime().block_on(async move {
                    let mut handles = Vec::with_capacity(targets.len());
                    for (host, port, community, oid) in targets {
                        let shared_ref = Arc::clone(&shared);
                        handles.push(tokio::spawn(async move {
                            let peer = tokio::net::lookup_host((host.as_str(), port))
                                .await
                                .map_err(TransportError::io)?
                                .find(SocketAddr::is_ipv4)
                                .ok_or_else(|| {
                                    Error::InvalidInput(format!(
                                        "could not resolve IPv4 address for {host}:{port}"
                                    ))
                                })?;
                            let target_transport: Arc<dyn UdpTransport> =
                                Arc::new(shared_ref.target(peer));
                            target_transport.open().await?;
                            let security = Arc::new(SecurityModel::Community(CommunityModel::new(
                                community.into_bytes(),
                                SnmpVersion::V2c,
                            )?));
                            let dispatcher = RequestDispatcher::new(
                                Arc::clone(&target_transport),
                                Arc::clone(&security),
                                timeout,
                                retries,
                                Arc::new(SystemRng),
                            )?;
                            let session = SnmpSession::from_parts(
                                security,
                                target_transport,
                                dispatcher,
                                None,
                            );
                            let mgr = Manager::from_session(session, SnmpVersion::V2c);
                            let vb = mgr.get_one(oid).await?;
                            mgr.close().await;
                            Ok::<VarBind, Error>(vb)
                        }));
                    }

                    let mut out = Vec::with_capacity(handles.len());
                    for handle in handles {
                        let vb = handle.await.map_err(|e| {
                            Error::InvalidInput(format!("concurrent poll task join failure: {e}"))
                        })??;
                        out.push(vb);
                    }
                    Ok::<Vec<VarBind>, Error>(out)
                })
            })
            .map_err(map_snmp_error)?;

        varbinds_to_py(py, &vbs)
    }
}

/// Native Rust SNMP engine (`trishul_snmp_rust`) exposed to Python via PyO3.
#[pymodule]
fn trishul_snmp_rust(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add_function(wrap_pyfunction!(parse_oid, m)?)?;
    m.add_function(wrap_pyfunction!(format_oid, m)?)?;
    m.add_function(wrap_pyfunction!(encode_v2c_get, m)?)?;
    m.add_function(wrap_pyfunction!(decode_v2c, m)?)?;
    m.add_class::<V2cClient>()?;
    m.add_class::<V3Client>()?;
    m.add_class::<SharedPoller>()?;
    Ok(())
}
