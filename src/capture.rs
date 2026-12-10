//! Captured ClientHellos: `TlsProfileExtraction`, what `TlsProfile.extract()`
//! makes of one, an editable profile with the fields it was built from and the
//! policies a single capture cannot establish; and `TlsMirror`, which sends
//! one again byte for byte, its key shares aside.

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList};

use lkprofile::{TlsMirrorReport, TlsMirrorScope};

use crate::fingerprint::{str_to_hello_style, PyTlsProfile};

/// One captured ClientHello taken apart: an editable `TlsProfile`, the
/// ClientHello's fields as captured, and notes on what the profile assumes.
#[pyclass(name = "TlsProfileExtraction", frozen)]
pub struct PyTlsProfileExtraction {
    inner: lkprofile::TlsProfileExtraction,
}

impl PyTlsProfileExtraction {
    /// Parse one ClientHello, bare or in complete TLS records, the way
    /// `TlsProfile.from_client_hello` does, keeping what it observed.
    pub(crate) fn extract(name: &str, data: &[u8]) -> PyResult<Self> {
        lkprofile::extract_tls_profile(name, data)
            .map(|inner| Self { inner })
            .map_err(|e| PyValueError::new_err(format!("Failed to parse ClientHello: {e}")))
    }
}

#[pymethods]
impl PyTlsProfileExtraction {
    /// The editable profile, a fresh copy on every access.
    #[getter]
    fn profile(&self) -> PyTlsProfile {
        PyTlsProfile {
            inner: self.inner.profile.clone(),
        }
    }

    /// The ClientHello's fields as captured, GREASE values and extension
    /// order included: `protocol_version`, `session_id_length`,
    /// `cipher_suites`, `compression_methods`, and `extensions` as
    /// `{"extension_type": int, "data": bytes}` dicts.
    #[getter]
    fn observed<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let hello = &self.inner.observed;
        let extensions = PyList::empty(py);
        for extension in &hello.extensions {
            let entry = PyDict::new(py);
            entry.set_item("extension_type", extension.extension_type)?;
            entry.set_item("data", PyBytes::new(py, &extension.data))?;
            extensions.append(entry)?;
        }
        let observed = PyDict::new(py);
        observed.set_item("protocol_version", hello.protocol_version)?;
        observed.set_item("session_id_length", hello.session_id_length)?;
        observed.set_item("cipher_suites", &hello.cipher_suites)?;
        observed.set_item(
            "compression_methods",
            PyList::new(py, &hello.compression_methods)?,
        )?;
        observed.set_item("extensions", extensions)?;
        Ok(observed)
    }

    /// What one capture cannot establish, as `{"field": str, "reason": str}`
    /// dicts, for review before the profile is reused.
    #[getter]
    fn requires_review<'py>(&self, py: Python<'py>) -> PyResult<Vec<Bound<'py, PyDict>>> {
        self.inner
            .requires_review
            .iter()
            .map(|note| {
                let entry = PyDict::new(py);
                entry.set_item("field", &note.field)?;
                entry.set_item("reason", &note.reason)?;
                Ok(entry)
            })
            .collect()
    }

    fn __repr__(&self) -> String {
        format!(
            "<TlsProfileExtraction {:?}: {} extensions, {} notes to review>",
            self.inner.profile.name,
            self.inner.observed.extensions.len(),
            self.inner.requires_review.len()
        )
    }
}

/// `scope=`, by the names upstream serializes the scopes with.
fn str_to_mirror_scope(scope: &str) -> PyResult<TlsMirrorScope> {
    match scope {
        "client_hello" => Ok(TlsMirrorScope::ClientHello),
        "initial_records" => Ok(TlsMirrorScope::InitialRecords),
        _ => Err(PyValueError::new_err(format!(
            "Unknown mirror scope: '{scope}'. Use: client_hello, initial_records"
        ))),
    }
}

/// The name `str_to_mirror_scope` takes for a scope.
fn mirror_scope_name(scope: TlsMirrorScope) -> &'static str {
    match scope {
        TlsMirrorScope::ClientHello => "client_hello",
        TlsMirrorScope::InitialRecords => "initial_records",
    }
}

/// A mirror's report as a dict: the scope asked for, whether the capture came
/// as records, and the byte ranges the handshake may change.
fn report_dict<'py>(py: Python<'py>, report: &TlsMirrorReport) -> PyResult<Bound<'py, PyDict>> {
    let changes = PyList::empty(py);
    for change in &report.allowed_changes {
        let entry = PyDict::new(py);
        entry.set_item("field", &change.field)?;
        entry.set_item("offset", change.offset)?;
        entry.set_item("length", change.length)?;
        entry.set_item("reason", &change.reason)?;
        changes.append(entry)?;
    }
    let dict = PyDict::new(py);
    dict.set_item("requested_scope", mirror_scope_name(report.requested_scope))?;
    dict.set_item("source_has_records", report.source_has_records)?;
    dict.set_item("allowed_changes", changes)?;
    Ok(dict)
}

/// A captured ClientHello prepared to be sent again as it is, but for fresh
/// key shares, on new TCP connections to the host it was captured for.
#[pyclass(name = "TlsMirror", frozen)]
pub struct PyTlsMirror {
    inner: lkprofile::TlsMirror,
}

#[pymethods]
impl PyTlsMirror {
    /// Check a capture against what strict mirroring supports and build the
    /// profile that sends it; `ValueError` names what stands in the way.
    #[new]
    #[pyo3(signature = (
        data,
        hostname,
        *,
        name = "mirror",
        scope = "client_hello",
        client_hello_style = None,
        confirmed_ech_grease = false,
        confirmed_static_extensions = None,
    ))]
    fn new(
        data: &[u8],
        hostname: &str,
        name: &str,
        scope: &str,
        client_hello_style: Option<&str>,
        confirmed_ech_grease: bool,
        confirmed_static_extensions: Option<Vec<u16>>,
    ) -> PyResult<Self> {
        let options = lkprofile::TlsMirrorOptions {
            scope: str_to_mirror_scope(scope)?,
            client_hello_style: client_hello_style
                .map(str_to_hello_style)
                .transpose()?
                .unwrap_or_default(),
            confirmed_ech_grease,
            confirmed_static_extensions: confirmed_static_extensions.unwrap_or_default(),
        };
        lkprofile::mirror_tls_client_hello(name, data, hostname, options)
            .map(|inner| Self { inner })
            .map_err(|e| PyValueError::new_err(format!("Cannot mirror ClientHello: {e}")))
    }

    /// The profile that sends the captured ClientHello, a fresh copy on every
    /// access, for `tls_profile=`.
    #[getter]
    fn profile(&self) -> PyTlsProfile {
        PyTlsProfile {
            inner: self.inner.profile().clone(),
        }
    }

    /// What preparing the mirror established: `requested_scope`,
    /// `source_has_records` and `allowed_changes`.
    #[getter]
    fn report<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        report_dict(py, self.inner.report())
    }

    /// Check bytes a client sent against the capture: `ValueError` unless they
    /// differ from it only where `report["allowed_changes"]` allows.
    fn verify_outbound<'py>(&self, py: Python<'py>, data: &[u8]) -> PyResult<Bound<'py, PyDict>> {
        let verification = self
            .inner
            .verify_outbound(data)
            .map_err(|e| PyValueError::new_err(format!("Outbound ClientHello differs: {e}")))?;
        let dict = PyDict::new(py);
        dict.set_item(
            "verified_scope",
            mirror_scope_name(verification.verified_scope),
        )?;
        dict.set_item("changed_offsets", verification.changed_offsets)?;
        dict.set_item("report", report_dict(py, &verification.report)?)?;
        Ok(dict)
    }

    fn __repr__(&self) -> String {
        format!(
            "<TlsMirror {:?}: {}, {} key share ranges may change>",
            self.inner.profile().name,
            mirror_scope_name(self.inner.report().requested_scope),
            self.inner.report().allowed_changes.len()
        )
    }
}
