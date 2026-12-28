//! PyO3 Python bindings (`trishul_snmp_rust`) for `trishul-snmp`.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use pyo3::exceptions::{PyRuntimeError, PyTimeoutError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList, PyString, PyTuple};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use trishul_snmp::codec::message::{SnmpVersion, decode_message, encode_message_parts};
use trishul_snmp::codec::pdu::{Pdu, StandardPduKind};
use trishul_snmp::error::TransportError;
use trishul_snmp::transport::shared::SharedUdpTransport;
use trishul_snmp::{
    AuthKey, AuthProtocol, Error, ErrorStatus, Manager, Oid, PrivKey, PrivProtocol, SnmpValue,
    UsmUser, V2cConfig, V3Config, VarBind, WalkOptions,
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

const DEFAULT_MAX_CONCURRENCY: usize = 256;

/// Sentinel value representing SNMPv2c/v3 `noSuchObject` (tag `0x80`).
#[pyclass(frozen, eq)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NoSuchObject;

#[pymethods]
impl NoSuchObject {
    #[new]
    fn new() -> Self {
        Self
    }

    fn __repr__(&self) -> &'static str {
        "NoSuchObject()"
    }

    fn __bool__(&self) -> bool {
        false
    }
}

/// Sentinel value representing SNMPv2c/v3 `noSuchInstance` (tag `0x81`).
#[pyclass(frozen, eq)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NoSuchInstance;

#[pymethods]
impl NoSuchInstance {
    #[new]
    fn new() -> Self {
        Self
    }

    fn __repr__(&self) -> &'static str {
        "NoSuchInstance()"
    }

    fn __bool__(&self) -> bool {
        false
    }
}

/// Sentinel value representing SNMPv2c/v3 `endOfMibView` (tag `0x82`).
#[pyclass(frozen, eq)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EndOfMibView;

#[pymethods]
impl EndOfMibView {
    #[new]
    fn new() -> Self {
        Self
    }

    fn __repr__(&self) -> &'static str {
        "EndOfMibView()"
    }

    fn __bool__(&self) -> bool {
        false
    }
}

fn duration_from_secs(secs: f64) -> PyResult<Duration> {
    if !secs.is_finite() || secs <= 0.0 {
        return Err(PyValueError::new_err(
            "timeout must be a positive finite number of seconds",
        ));
    }
    Duration::try_from_secs_f64(secs).map_err(|_| PyValueError::new_err("timeout is out of range"))
}

fn text_to_py(py: Python<'_>, buf: &mut String, value: impl std::fmt::Display) -> PyObject {
    buf.clear();
    write!(buf, "{value}").expect("writing to a String cannot fail");
    PyString::new(py, buf).into_any().unbind()
}

fn snmp_value_to_py(
    py: Python<'_>,
    val: &SnmpValue,
    scratch: Option<&mut String>,
) -> PyResult<PyObject> {
    Ok(match val {
        SnmpValue::Integer(v) => v.into_pyobject(py)?.into_any().unbind(),
        SnmpValue::OctetString(b) | SnmpValue::Opaque(b) => PyBytes::new(py, b).into_any().unbind(),
        SnmpValue::Null => py.None(),
        SnmpValue::NoSuchObject => Py::new(py, NoSuchObject)?.into_any(),
        SnmpValue::NoSuchInstance => Py::new(py, NoSuchInstance)?.into_any(),
        SnmpValue::EndOfMibView => Py::new(py, EndOfMibView)?.into_any(),
        SnmpValue::ObjectIdentifier(oid) => match scratch {
            Some(buf) => text_to_py(py, buf, oid),
            None => oid.display().into_pyobject(py)?.into_any().unbind(),
        },
        SnmpValue::IpAddress(ip) => match scratch {
            Some(buf) => text_to_py(py, buf, ip),
            None => ip.to_string().into_pyobject(py)?.into_any().unbind(),
        },
        SnmpValue::Counter32(v) | SnmpValue::Gauge32(v) | SnmpValue::TimeTicks(v) => {
            v.into_pyobject(py)?.into_any().unbind()
        }
        SnmpValue::Counter64(v) => v.into_pyobject(py)?.into_any().unbind(),
    })
}

fn varbind_to_py(py: Python<'_>, vb: &VarBind) -> PyResult<(String, PyObject)> {
    Ok((vb.oid.display(), snmp_value_to_py(py, &vb.value, None)?))
}

fn varbinds_to_py(py: Python<'_>, vbs: &[VarBind]) -> PyResult<Py<PyList>> {
    let mut oid_buf = String::with_capacity(64);
    let mut items: Vec<Bound<'_, PyTuple>> = Vec::with_capacity(vbs.len());
    for vb in vbs {
        oid_buf.clear();
        let _ = write!(&mut oid_buf, "{}", vb.oid);
        let py_oid = PyString::new(py, &oid_buf).into_any();
        // PyString now owns the name, so the same scratch can format the value.
        let py_val = snmp_value_to_py(py, &vb.value, Some(&mut oid_buf))?.into_bound(py);
        items.push(PyTuple::new(py, [py_oid, py_val])?);
    }
    Ok(PyList::new(py, items)?.unbind())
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
    if oids.len() == 1 {
        let vb = manager
            .get_one(oids.into_iter().next().expect("len == 1"))
            .await?;
        return Ok(vec![vb]);
    }
    // Fast path: batch into a single multi-OID GET PDU (with automatic TooBig
    // splitting inside `Manager::get`), falling back to bounded concurrent
    // single-OID requests only if the agent returns a non-zero error_status or
    // mismatched varbind count.
    let resp = manager.get(oids.iter().map(String::as_str)).await?;
    if resp.error_status == ErrorStatus::NoError && resp.varbinds.len() == oids.len() {
        return Ok(resp.varbinds);
    }
    let total = oids.len();
    let sem = Arc::new(Semaphore::new(DEFAULT_MAX_CONCURRENCY));
    let mut set = JoinSet::new();
    for (idx, oid) in oids.into_iter().enumerate() {
        let mgr = Arc::clone(&manager);
        let permit_sem = Arc::clone(&sem);
        set.spawn(async move {
            let _permit = permit_sem
                .acquire_owned()
                .await
                .map_err(|e| Error::InvalidInput(format!("semaphore closed: {e}")))?;
            let vb = mgr.get_one(oid).await?;
            Ok::<(usize, VarBind), Error>((idx, vb))
        });
    }
    let mut ordered: Vec<Option<VarBind>> = vec![None; total];
    while let Some(joined) = set.join_next().await {
        let (idx, vb) = joined
            .map_err(|e| Error::InvalidInput(format!("concurrent task join failure: {e}")))??;
        ordered[idx] = Some(vb);
    }
    Ok(ordered.into_iter().flatten().collect())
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

fn encode_v2c_get_inner(
    community: &[u8],
    request_id: i32,
    oids: &[String],
) -> Result<Vec<u8>, Error> {
    let mut varbinds = Vec::with_capacity(oids.len());
    for oid_str in oids {
        let oid = Oid::parse(oid_str).map_err(|e| Error::InvalidInput(e.to_string()))?;
        varbinds.push(VarBind::new(oid, SnmpValue::Null));
    }
    let pdu = Pdu::Standard {
        kind: StandardPduKind::GetRequest,
        request_id,
        error_status: 0,
        error_index: 0,
        varbinds,
    };
    encode_message_parts(SnmpVersion::V2c, community, &pdu).map_err(Error::from)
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
    // Avoid GIL release/reacquire and community cloning on small packets where
    // BER encoding takes < 1 µs.
    let encoded = if oids.len() <= 16 {
        encode_v2c_get_inner(community, request_id, &oids).map_err(map_snmp_error)?
    } else {
        let community_owned = community.to_vec();
        py.allow_threads(move || encode_v2c_get_inner(&community_owned, request_id, &oids))
            .map_err(map_snmp_error)?
    };
    Ok(PyBytes::new(py, &encoded).unbind())
}

/// Decodes a BER-encoded SNMPv1/v2c message into a Python dictionary.
#[pyfunction]
fn decode_v2c(py: Python<'_>, data: &[u8]) -> PyResult<Py<PyDict>> {
    let msg = if data.len() <= 1024 {
        decode_message(data).map_err(|e| map_snmp_error(Error::from(e)))?
    } else {
        let raw = data.to_vec();
        py.allow_threads(move || decode_message(&raw).map_err(Error::from))
            .map_err(map_snmp_error)?
    };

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

    /// Issues SNMPv2c GET requests for all `oids`, preserving input order.
    fn get_many(&self, py: Python<'_>, oids: Vec<String>) -> PyResult<Py<PyList>> {
        if oids.is_empty() {
            return Ok(PyList::empty(py).unbind());
        }
        let mgr = Arc::clone(&self.manager);
        let vbs = py
            .allow_threads(move || runtime().block_on(manager_get_many(mgr, oids)))
            .map_err(map_snmp_error)?;
        varbinds_to_py(py, &vbs)
    }

    /// Walks the subtree rooted at `root_oid` using `GetNextRequest`.
    fn walk(&self, py: Python<'_>, root_oid: String) -> PyResult<Py<PyList>> {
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
    ) -> PyResult<Py<PyList>> {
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

    /// Closes the underlying UDP socket and releases transport resources.
    fn close(&self, py: Python<'_>) {
        let mgr = Arc::clone(&self.manager);
        py.allow_threads(move || runtime().block_on(mgr.close()));
    }

    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    #[pyo3(signature = (_exc_type=None, _exc_value=None, _traceback=None))]
    fn __exit__(
        &self,
        py: Python<'_>,
        _exc_type: Option<&Bound<'_, PyAny>>,
        _exc_value: Option<&Bound<'_, PyAny>>,
        _traceback: Option<&Bound<'_, PyAny>>,
    ) {
        self.close(py);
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

    /// Issues SNMPv3 GET requests for all `oids`, preserving input order.
    fn get_many(&self, py: Python<'_>, oids: Vec<String>) -> PyResult<Py<PyList>> {
        if oids.is_empty() {
            return Ok(PyList::empty(py).unbind());
        }
        let mgr = Arc::clone(&self.manager);
        let vbs = py
            .allow_threads(move || runtime().block_on(manager_get_many(mgr, oids)))
            .map_err(map_snmp_error)?;
        varbinds_to_py(py, &vbs)
    }

    /// Walks the subtree rooted at `root_oid` using `GetNextRequest`.
    fn walk(&self, py: Python<'_>, root_oid: String) -> PyResult<Py<PyList>> {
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
    ) -> PyResult<Py<PyList>> {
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

    /// Closes the underlying UDP socket and releases transport resources.
    fn close(&self, py: Python<'_>) {
        let mgr = Arc::clone(&self.manager);
        py.allow_threads(move || runtime().block_on(mgr.close()));
    }

    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    #[pyo3(signature = (_exc_type=None, _exc_value=None, _traceback=None))]
    fn __exit__(
        &self,
        py: Python<'_>,
        _exc_type: Option<&Bound<'_, PyAny>>,
        _exc_value: Option<&Bound<'_, PyAny>>,
        _traceback: Option<&Bound<'_, PyAny>>,
    ) {
        self.close(py);
    }
}

type CachedSessionMap = HashMap<(String, u16, String), Arc<Manager>>;

const MAX_CACHED_POLLER_SESSIONS: usize = 4096;

/// Shared-socket multi-target SNMPv2c fleet poller backed by `SharedUdpTransport`.
#[pyclass]
struct SharedPoller {
    shared: Arc<SharedUdpTransport>,
    sessions: Arc<RwLock<CachedSessionMap>>,
    timeout: Duration,
    retries: u32,
    max_concurrency: usize,
}

#[pymethods]
impl SharedPoller {
    #[new]
    #[pyo3(signature = (timeout=2.0, retries=2, bind_addr="0.0.0.0:0", max_concurrency=DEFAULT_MAX_CONCURRENCY))]
    fn new(
        py: Python<'_>,
        timeout: f64,
        retries: u32,
        bind_addr: &str,
        max_concurrency: usize,
    ) -> PyResult<Self> {
        let timeout_dur = duration_from_secs(timeout)?;
        if max_concurrency == 0 {
            return Err(PyValueError::new_err(
                "max_concurrency must be greater than 0",
            ));
        }
        let parsed_bind: SocketAddr = bind_addr
            .parse()
            .map_err(|e| PyValueError::new_err(format!("invalid bind_addr '{bind_addr}': {e}")))?;
        let shared = py
            .allow_threads(|| runtime().block_on(SharedUdpTransport::bind(parsed_bind)))
            .map_err(|e| map_snmp_error(Error::from(e)))?;
        Ok(Self {
            shared,
            sessions: Arc::new(RwLock::new(HashMap::new())),
            timeout: timeout_dur,
            retries,
            max_concurrency,
        })
    }

    /// Polls `(host, port, community, oid)` targets concurrently over a single shared UDP socket.
    fn poll_v2c(
        &self,
        py: Python<'_>,
        targets: Vec<(String, u16, String, String)>,
    ) -> PyResult<Py<PyList>> {
        if targets.is_empty() {
            return Ok(PyList::empty(py).unbind());
        }
        let total = targets.len();
        let shared = Arc::clone(&self.shared);
        let sessions = Arc::clone(&self.sessions);
        let timeout = self.timeout;
        let retries = self.retries;
        let max_concurrency = self.max_concurrency;

        let vbs = py
            .allow_threads(move || {
                runtime().block_on(async move {
                    let sem = Arc::new(Semaphore::new(max_concurrency));
                    let mut set = JoinSet::new();
                    for (idx, (host, port, community, oid)) in targets.into_iter().enumerate() {
                        let shared_ref = Arc::clone(&shared);
                        let sessions_ref = Arc::clone(&sessions);
                        let permit_sem = Arc::clone(&sem);
                        set.spawn(async move {
                            let _permit = permit_sem.acquire_owned().await.map_err(|e| {
                                Error::InvalidInput(format!("semaphore closed: {e}"))
                            })?;
                            let key = (host, port, community);
                            let cached = {
                                let guard = sessions_ref
                                    .read()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                guard.get(&key).cloned()
                            };
                            let (mgr, ephemeral) = if let Some(mgr) = cached {
                                (mgr, false)
                            } else {
                                let cfg = V2cConfig::new(key.0.as_str(), key.2.as_str())
                                    .with_port(port)
                                    .with_timeout(timeout)
                                    .with_retries(retries);
                                let new_mgr =
                                    Arc::new(Manager::connect_v2c_shared(cfg, &shared_ref).await?);
                                let (existing_opt, is_ephemeral) = {
                                    let mut guard = sessions_ref
                                        .write()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                    if let Some(existing) = guard.get(&key).cloned() {
                                        (Some(existing), false)
                                    } else if guard.len() < MAX_CACHED_POLLER_SESSIONS {
                                        guard.insert(key, Arc::clone(&new_mgr));
                                        (None, false)
                                    } else {
                                        (None, true)
                                    }
                                };
                                if let Some(existing) = existing_opt {
                                    new_mgr.close().await;
                                    (existing, false)
                                } else {
                                    (new_mgr, is_ephemeral)
                                }
                            };
                            let res = mgr.get_one(oid).await;
                            if ephemeral {
                                mgr.close().await;
                            }
                            Ok::<(usize, VarBind), Error>((idx, res?))
                        });
                    }

                    let mut ordered: Vec<Option<VarBind>> = vec![None; total];
                    while let Some(joined) = set.join_next().await {
                        let (idx, vb) = joined.map_err(|e| {
                            Error::InvalidInput(format!("concurrent poll task join failure: {e}"))
                        })??;
                        ordered[idx] = Some(vb);
                    }
                    Ok::<Vec<VarBind>, Error>(ordered.into_iter().flatten().collect())
                })
            })
            .map_err(map_snmp_error)?;

        varbinds_to_py(py, &vbs)
    }

    /// Stops the shared UDP receive pump task and releases cached sessions and the socket.
    fn close(&self, py: Python<'_>) {
        let shared = Arc::clone(&self.shared);
        let sessions = Arc::clone(&self.sessions);
        py.allow_threads(move || {
            runtime().block_on(async move {
                let drained: Vec<Arc<Manager>> = {
                    let mut guard = sessions
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.drain().map(|(_, mgr)| mgr).collect()
                };
                for mgr in drained {
                    mgr.close().await;
                }
                shared.close().await;
            })
        });
    }

    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    #[pyo3(signature = (_exc_type=None, _exc_value=None, _traceback=None))]
    fn __exit__(
        &self,
        py: Python<'_>,
        _exc_type: Option<&Bound<'_, PyAny>>,
        _exc_value: Option<&Bound<'_, PyAny>>,
        _traceback: Option<&Bound<'_, PyAny>>,
    ) {
        self.close(py);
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
    m.add_class::<NoSuchObject>()?;
    m.add_class::<NoSuchInstance>()?;
    m.add_class::<EndOfMibView>()?;
    m.add_class::<V2cClient>()?;
    m.add_class::<V3Client>()?;
    m.add_class::<SharedPoller>()?;
    Ok(())
}
