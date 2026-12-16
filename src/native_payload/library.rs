//! Shared Python modules shipped with a collector. A manifest names a library
//! from the closed table below; the controller expands it to the pinned module
//! sources compiled into this binary and sends them in the same frame as the
//! collector. Nothing on the target is trusted or looked up: the bootstrap
//! verifies each module's SHA-256 against the spec before the collector runs.
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

/// Hard bound on the combined size of the modules in one frame.
pub(crate) const MAX_LIBRARY_BYTES: usize = 1_048_576;
/// Hard bound on the number of modules in one frame.
pub(crate) const MAX_LIBRARY_MODULES: usize = 8;

/// Whether `count` modules totalling `bytes` fit one frame.
pub(crate) fn fits(count: usize, bytes: usize) -> bool {
    count <= MAX_LIBRARY_MODULES && bytes <= MAX_LIBRARY_BYTES
}

pub(crate) struct LibraryModule {
    /// The `sys.modules` key and the name collectors import.
    pub(crate) name: &'static str,
    pub(crate) source: &'static str,
    sha256: OnceLock<String>,
}

impl LibraryModule {
    pub(crate) const fn new(name: &'static str, source: &'static str) -> Self {
        Self {
            name,
            source,
            sha256: OnceLock::new(),
        }
    }

    pub(crate) fn sha256(&self) -> &str {
        self.sha256
            .get_or_init(|| hex::encode(Sha256::digest(self.source.as_bytes())))
    }
}

pub(crate) struct Library {
    pub(crate) name: &'static str,
    /// In dependency order: a module imports only earlier ones by name.
    pub(crate) modules: [LibraryModule; 4],
    /// Standard-library modules the shipped sources import. The controller
    /// unions these into the manifest's `requirements.modules`, so a target
    /// whose interpreter lacks one is reported as `dependency_unavailable`
    /// before the collector runs.
    pub(crate) requires: &'static [&'static str],
}

static LIBRARIES: [Library; 1] = [Library {
    name: "estus_ethtool",
    modules: [
        LibraryModule::new("estus_nlspec", include_str!("libraries/estus_nlspec.py")),
        LibraryModule::new("estus_ynl", include_str!("libraries/estus_ynl.py")),
        LibraryModule::new(
            "estus_ethtool_spec",
            include_str!("libraries/estus_ethtool_spec.py"),
        ),
        LibraryModule::new("estus_ethtool", include_str!("libraries/estus_ethtool.py")),
    ],
    requires: &[
        "array",
        "builtins",
        "collections",
        "enum",
        "errno",
        "fcntl",
        "functools",
        "ipaddress",
        "json",
        "os",
        "queue",
        "random",
        "selectors",
        "socket",
        "struct",
        "sys",
        "time",
        "uuid",
    ],
}];

pub(crate) fn lookup(name: &str) -> Option<&'static Library> {
    LIBRARIES.iter().find(|library| library.name == name)
}

/// The modules for the named libraries, in manifest order, each once.
/// Unknown names are skipped; `validate_manifest` rejects them first.
pub(crate) fn expand(names: &[String]) -> Vec<&'static LibraryModule> {
    let mut modules: Vec<&'static LibraryModule> = Vec::new();
    for library in names.iter().filter_map(|name| lookup(name)) {
        for module in &library.modules {
            if !modules.iter().any(|seen| seen.name == module.name) {
                modules.push(module);
            }
        }
    }
    modules
}

/// Standard-library modules the named libraries need on the target.
pub(crate) fn required_modules(names: &[String]) -> impl Iterator<Item = &'static str> {
    names
        .iter()
        .filter_map(|name| lookup(name))
        .flat_map(|library| library.requires.iter().copied())
}

/// The spec's `libraries` array: one `{name, sha256, len}` per module, in
/// the order the bytes follow the collector source in the frame.
pub(crate) fn descriptors(modules: &[&LibraryModule]) -> Value {
    Value::Array(
        modules
            .iter()
            .map(|module| {
                json!({
                    "name": module.name,
                    "sha256": module.sha256(),
                    "len": module.source.len(),
                })
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expansion_is_ordered_and_deduplicated() {
        let names = ["estus_ethtool".to_owned(), "estus_ethtool".to_owned()];
        let modules = expand(&names);
        let stems: Vec<_> = modules.iter().map(|module| module.name).collect();
        assert_eq!(
            stems,
            [
                "estus_nlspec",
                "estus_ynl",
                "estus_ethtool_spec",
                "estus_ethtool"
            ]
        );
        assert!(expand(&["nonsense".to_owned()]).is_empty());
    }

    #[test]
    fn shipped_modules_fit_the_frame_bounds() {
        for library in &LIBRARIES {
            let total: usize = library.modules.iter().map(|m| m.source.len()).sum();
            assert!(library.modules.len() <= MAX_LIBRARY_MODULES);
            assert!(
                total <= MAX_LIBRARY_BYTES,
                "{} is {total} bytes",
                library.name
            );
        }
    }

    /// A shipped module may import only its siblings or a standard module the
    /// library declares in `requires`; otherwise the target's prerequisite
    /// check would not cover what the collector needs.
    #[test]
    fn imports_are_declared_requirements() {
        for library in &LIBRARIES {
            for module in &library.modules {
                for line in module.source.lines() {
                    let line = line.trim_start();
                    let tops: Vec<&str> = if let Some(rest) = line.strip_prefix("import ") {
                        rest.split(',').collect()
                    } else if let Some(rest) = line.strip_prefix("from ") {
                        rest.split_whitespace().take(1).collect()
                    } else {
                        continue;
                    };
                    for target in tops {
                        let top = target
                            .split_whitespace()
                            .next()
                            .and_then(|path| path.split('.').next())
                            .unwrap_or_default();
                        // `from . import x` has no top-level module, and the
                        // bootstrap installs `estus_runtime` for every collector.
                        if top.is_empty()
                            || top == "estus_runtime"
                            || library.modules.iter().any(|m| m.name == top)
                            || library.requires.contains(&top)
                        {
                            continue;
                        }
                        panic!("{} imports undeclared module {top:?}", module.name);
                    }
                }
            }
        }
    }
}
