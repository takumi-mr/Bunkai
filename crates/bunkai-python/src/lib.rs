//! Local Python bindings. No interpreter is linked into the server or desktop application.
use bunkai_service::{ErrorKind, RawOptions, Service};
use pyo3::{
    exceptions::{PyLookupError, PyRuntimeError, PyValueError},
    prelude::*,
};
use std::path::PathBuf;

fn failure(err: bunkai_service::Error) -> PyErr {
    match err.kind {
        ErrorKind::BadRequest => PyValueError::new_err(err.message),
        ErrorKind::NotFound => PyLookupError::new_err(err.message),
        ErrorKind::Internal => PyRuntimeError::new_err(err.message),
    }
}

// Keep the same nested dictionaries, lists and address strings as the GUI.
fn data<T: serde::Serialize>(
    py: Python<'_>,
    result: bunkai_service::Result<T>,
) -> PyResult<Py<PyAny>> {
    let json = serde_json::to_string(&result.map_err(failure)?)
        .map_err(|err| PyRuntimeError::new_err(err.to_string()))?;
    Ok(py.import("json")?.call_method1("loads", (json,))?.unbind())
}

/// An independent analysis session for one binary or project.
#[pyclass(module = "bunkai", frozen)]
struct Analysis {
    service: Service,
}

#[pymethods]
impl Analysis {
    #[new]
    fn new(py: Python<'_>, path: PathBuf) -> PyResult<Self> {
        let path = path
            .to_str()
            .ok_or_else(|| PyValueError::new_err("Expected a UTF-8 path"))?;
        let service = Service::new();
        py.detach(|| service.open_path(path, &RawOptions::default()))
            .map_err(failure)?;
        Ok(Self { service })
    }

    fn info(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        data(py, self.service.info())
    }

    fn functions(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        data(py, self.service.functions())
    }

    fn symbols(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        data(py, self.service.symbols())
    }

    fn strings(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        data(py, self.service.strings())
    }

    fn resolve(&self, py: Python<'_>, query: &str) -> PyResult<Py<PyAny>> {
        data(py, self.service.resolve(query))
    }

    fn function(&self, py: Python<'_>, addr: &str) -> PyResult<Py<PyAny>> {
        data(py, self.service.function(addr))
    }

    fn xrefs(&self, py: Python<'_>, addr: &str) -> PyResult<Py<PyAny>> {
        data(py, self.service.xrefs(addr))
    }

    fn callgraph(&self, py: Python<'_>, addr: &str) -> PyResult<Py<PyAny>> {
        data(py, self.service.callgraph(addr))
    }

    #[pyo3(signature = (addr, length=256))]
    fn hex(&self, py: Python<'_>, addr: &str, length: usize) -> PyResult<Py<PyAny>> {
        data(py, self.service.hex(addr, Some(length)))
    }

    fn decompile(&self, py: Python<'_>, addr: &str) -> PyResult<Py<PyAny>> {
        data(py, py.detach(|| self.service.decompile(addr)))
    }

    /// Persist a name in the file's annotations.
    fn rename(&self, addr: &str, name: &str) -> PyResult<()> {
        self.service.rename(addr, name).map(|_| ()).map_err(failure)
    }

    /// Persist a comment in the file's annotations.
    fn comment(&self, addr: &str, text: &str) -> PyResult<()> {
        self.service
            .comment(addr, text)
            .map(|_| ())
            .map_err(failure)
    }
}

#[pymodule]
fn bunkai(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<Analysis>()
}
