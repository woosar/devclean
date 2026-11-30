use crate::data_structures::Language;

/// A package registry as OSV.dev names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Ecosystem {
    CratesIo,
    Npm,
    PyPI,
    NuGet,
}

impl Ecosystem {
    pub fn osv_name(self) -> &'static str {
        match self {
            Ecosystem::CratesIo => "crates.io",
            Ecosystem::Npm => "npm",
            Ecosystem::PyPI => "PyPI",
            Ecosystem::NuGet => "NuGet",
        }
    }

    pub fn from_osv(name: &str) -> Option<Self> {
        [Ecosystem::CratesIo, Ecosystem::Npm, Ecosystem::PyPI, Ecosystem::NuGet].into_iter().find(|e| e.osv_name() == name)
    }

    pub fn language(self) -> Language {
        match self {
            Ecosystem::CratesIo => Language::Rust,
            Ecosystem::Npm => Language::Node,
            Ecosystem::PyPI => Language::Python,
            Ecosystem::NuGet => Language::DotNet,
        }
    }

    /// The command that moves a dependency to `fixed`, shown as a hint in reports.
    pub fn upgrade_hint(self, name: &str, fixed: &str) -> String {
        match self {
            Ecosystem::CratesIo => format!("cargo update -p {name} --precise {fixed}"),
            Ecosystem::Npm => format!("npm install {name}@{fixed}"),
            Ecosystem::PyPI => format!("pip install \"{name}>={fixed}\""),
            Ecosystem::NuGet => format!("dotnet add package {name} --version {fixed}"),
        }
    }
}
