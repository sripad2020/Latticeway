//! Python bindings: `import latticeway`.
//!
//! Every blocking call releases the GIL, so other Python threads keep
//! running while a handshake, transfer or ping is in progress. Each
//! `Client` and `Gateway` owns its own Tokio runtime.

#[pyo3::pymodule(name = "latticeway")]
mod latticeway {
    use std::path::PathBuf;
    use std::sync::Mutex;

    use pyo3::exceptions::PyRuntimeError;
    use pyo3::prelude::*;
    use pyo3::types::PyDict;
    use tokio::sync::watch;
    use zt_common::enroll::Service;
    use zt_common::keys;
    use zt_core::config::{ClientConfig, ServerConfig};
    use zt_server::{audit, setup};

    fn err(e: anyhow::Error) -> PyErr {
        PyRuntimeError::new_err(format!("{e:#}"))
    }

    fn runtime() -> PyResult<tokio::runtime::Runtime> {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("latticeway-py")
            .build()
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))
    }

    /// Library version.
    #[pyfunction]
    fn version() -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    /// Creates a gateway. Returns (config_path, peer_id, tls_fingerprint).
    #[pyfunction]
    #[pyo3(signature = (dir, name, listen, public_addr, insecure_no_passphrase = false))]
    fn server_init(
        py: Python<'_>,
        dir: PathBuf,
        name: String,
        listen: String,
        public_addr: String,
        insecure_no_passphrase: bool,
    ) -> PyResult<(String, String, String)> {
        let listen = listen.parse().map_err(|_| PyRuntimeError::new_err("listen must be ip:port"))?;
        let r = py
            .detach(|| setup::init_server(&dir, &name, listen, &public_addr, insecure_no_passphrase))
            .map_err(err)?;
        Ok((
            r.config_path.display().to_string(),
            r.peer_id.to_string(),
            r.tls_fingerprint.unwrap_or_default(),
        ))
    }

    /// Creates a client identity. Returns (config_path, peer_id, enrollment_request_path).
    #[pyfunction]
    #[pyo3(signature = (dir, name, insecure_no_passphrase = false))]
    fn client_init(py: Python<'_>, dir: PathBuf, name: String, insecure_no_passphrase: bool) -> PyResult<(String, String, String)> {
        let r = py
            .detach(|| zt_client::setup::init_client(&dir, &name, insecure_no_passphrase))
            .map_err(err)?;
        Ok((
            r.config_path.display().to_string(),
            r.peer_id.to_string(),
            r.request_path.display().to_string(),
        ))
    }

    /// Approves an enrollment request. `services` is a list such as ["ztop", "voquic"].
    #[pyfunction]
    fn approve(py: Python<'_>, config: PathBuf, request: PathBuf, services: Vec<String>, out: PathBuf) -> PyResult<String> {
        let svcs = services
            .iter()
            .map(|s| Service::parse(s))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| err(e.into()))?;
        let peer = py.detach(|| setup::approve(&config, &request, &svcs, &out)).map_err(err)?;
        Ok(peer.to_string())
    }

    #[pyfunction]
    #[pyo3(signature = (config, peer_id, reason = "revoked by administrator".to_string()))]
    fn revoke(py: Python<'_>, config: PathBuf, peer_id: String, reason: String) -> PyResult<()> {
        py.detach(|| setup::revoke(&config, &peer_id, &reason)).map_err(err)
    }

    /// Installs a capsule. Returns (server_name, server_addr, server_peer_id).
    #[pyfunction]
    fn import_capsule(py: Python<'_>, config: PathBuf, capsule: PathBuf) -> PyResult<(String, String, String)> {
        let c = py.detach(|| zt_client::setup::import_capsule(&config, &capsule)).map_err(err)?;
        Ok((c.server_name, c.server_addr, c.server_identity.peer_id().to_string()))
    }

    /// Verifies the gateway audit logs; returns the number of records checked.
    #[pyfunction]
    fn verify_audit(py: Python<'_>, config: PathBuf) -> PyResult<u64> {
        py.detach(|| -> anyhow::Result<u64> {
            let cfg = ServerConfig::load(&config)?;
            let log = cfg.resolve(&cfg.server.audit_log);
            let mut n = 0;
            for p in [log.clone(), audit::admin_log_path(&log)] {
                if p.exists() {
                    n += audit::verify(&p)?;
                }
            }
            Ok(n)
        })
        .map_err(err)
    }

    /// A connected client. Use as a context manager to close automatically.
    #[pyclass]
    struct Client {
        rt: tokio::runtime::Runtime,
        inner: Mutex<Option<zt_client::client::Client>>,
    }

    #[pymethods]
    impl Client {
        /// Connects using the client configuration file.
        #[new]
        #[pyo3(signature = (config, server_addr = None))]
        fn new(py: Python<'_>, config: PathBuf, server_addr: Option<String>) -> PyResult<Self> {
            let rt = runtime()?;
            let client = py
                .detach(|| {
                    rt.block_on(async {
                        let mut cfg = ClientConfig::load(&config)?;
                        if server_addr.is_some() {
                            cfg.client.server_addr = server_addr;
                        }
                        let id = keys::load_identity(&cfg.resolve(&cfg.client.identity_file), &cfg.security)?;
                        zt_client::client::Client::connect(cfg, std::sync::Arc::new(id)).await
                    })
                })
                .map_err(err)?;
            Ok(Self {
                rt,
                inner: Mutex::new(Some(client)),
            })
        }

        /// Heartbeat round trip. Returns (rtt_ms, trust_score).
        fn ping(&self, py: Python<'_>) -> PyResult<(f64, f64)> {
            py.detach(|| {
                let g = self.inner.lock().map_err(|_| anyhow::anyhow!("client lock poisoned"))?;
                let c = g.as_ref().ok_or_else(|| anyhow::anyhow!("client is closed"))?;
                let p = self.rt.block_on(c.ping())?;
                Ok::<_, anyhow::Error>((p.rtt.as_secs_f64() * 1000.0, p.trust_score))
            })
            .map_err(err)
        }

        /// Sends a file. Returns a dict with accepted, stored_name, message, bytes.
        fn send_file<'py>(&self, py: Python<'py>, path: PathBuf) -> PyResult<Bound<'py, PyDict>> {
            let r = py
                .detach(|| {
                    let g = self.inner.lock().map_err(|_| anyhow::anyhow!("client lock poisoned"))?;
                    let c = g.as_ref().ok_or_else(|| anyhow::anyhow!("client is closed"))?;
                    self.rt.block_on(c.send_file(&path, None))
                })
                .map_err(err)?;
            let d = PyDict::new(py);
            d.set_item("accepted", r.accepted)?;
            d.set_item("stored_name", r.stored_name)?;
            d.set_item("message", r.message)?;
            d.set_item("bytes", r.bytes)?;
            Ok(d)
        }

        /// Hex session identifier of the post-quantum session.
        fn session_id(&self) -> PyResult<String> {
            let g = self.inner.lock().map_err(|_| PyRuntimeError::new_err("client lock poisoned"))?;
            let c = g.as_ref().ok_or_else(|| PyRuntimeError::new_err("client is closed"))?;
            Ok(c.session().session_id_hex())
        }

        fn close(&self, py: Python<'_>) -> PyResult<()> {
            py.detach(|| {
                if let Ok(mut g) = self.inner.lock() {
                    if let Some(c) = g.take() {
                        self.rt.block_on(c.close());
                    }
                }
            });
            Ok(())
        }

        fn __enter__(slf: Py<Self>) -> Py<Self> {
            slf
        }

        fn __exit__(&self, py: Python<'_>, _t: Option<Py<PyAny>>, _v: Option<Py<PyAny>>, _tb: Option<Py<PyAny>>) -> PyResult<bool> {
            self.close(py)?;
            Ok(false)
        }
    }

    /// A gateway running on background threads.
    #[pyclass]
    struct Gateway {
        addr: String,
        stop: Mutex<Option<watch::Sender<bool>>>,
        thread: Mutex<Option<std::thread::JoinHandle<anyhow::Result<()>>>>,
    }

    #[pymethods]
    impl Gateway {
        /// Loads the configuration and starts serving.
        #[new]
        fn new(py: Python<'_>, config: PathBuf) -> PyResult<Self> {
            let (tx, rx) = watch::channel(false);
            let (ready_tx, ready_rx) = std::sync::mpsc::channel::<anyhow::Result<String>>();
            let thread = std::thread::Builder::new()
                .name("latticeway-gateway".into())
                .spawn(move || -> anyhow::Result<()> {
                    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
                    rt.block_on(async move {
                        let started = (|| {
                            let cfg = ServerConfig::load(&config)?;
                            let id = zt_server::secrets::load_gateway_identity(&cfg)?;
                            zt_server::server::Server::bind(cfg, id)
                        })();
                        match started {
                            Ok(server) => {
                                let _ = ready_tx.send(server.local_addr().map(|a| a.to_string()));
                                server.run(rx).await
                            }
                            Err(e) => {
                                let msg = format!("{e:#}");
                                let _ = ready_tx.send(Err(e));
                                Err(anyhow::anyhow!(msg))
                            }
                        }
                    })
                })
                .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
            let addr = py
                .detach(move || {
                    ready_rx
                        .recv()
                        .map_err(|_| anyhow::anyhow!("gateway thread exited during start"))
                        .and_then(|r| r)
                })
                .map_err(err)?;
            Ok(Self {
                addr,
                stop: Mutex::new(Some(tx)),
                thread: Mutex::new(Some(thread)),
            })
        }

        /// Address the gateway is listening on.
        #[getter]
        fn address(&self) -> String {
            self.addr.clone()
        }

        /// Stops accepting, closes sessions and waits for shutdown.
        fn stop(&self, py: Python<'_>) -> PyResult<()> {
            if let Some(tx) = self.stop.lock().ok().and_then(|mut g| g.take()) {
                let _ = tx.send(true);
            }
            let handle = self.thread.lock().ok().and_then(|mut g| g.take());
            if let Some(h) = handle {
                py.detach(|| h.join().map_err(|_| anyhow::anyhow!("gateway thread panicked")).and_then(|r| r))
                    .map_err(err)?;
            }
            Ok(())
        }

        fn __enter__(slf: Py<Self>) -> Py<Self> {
            slf
        }

        fn __exit__(&self, py: Python<'_>, _t: Option<Py<PyAny>>, _v: Option<Py<PyAny>>, _tb: Option<Py<PyAny>>) -> PyResult<bool> {
            self.stop(py)?;
            Ok(false)
        }
    }
}
