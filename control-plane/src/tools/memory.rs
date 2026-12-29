//! The memory that the container still has: its cgroup limit less what its processes use. The kernel stops the
//! whole container at the limit (`memory.oom.group`), so a large run looks here first.

use std::{
    io,
    path::{Path, PathBuf},
};

const CGROUP: &str = "/sys/fs/cgroup";
const TEST_CGROUP: &str = "SUPPLY_CHAIN_TEST_CGROUP";

/// The folder with the cgroup v2 files of the container.
#[derive(Clone, Debug)]
pub struct Cgroup(PathBuf);

impl Cgroup {
    /// The container's own, or `SUPPLY_CHAIN_TEST_CGROUP` (tests only).
    pub fn from_env() -> Self {
        let set = std::env::var_os(TEST_CGROUP).filter(|value| !value.is_empty());
        if let Some(folder) = &set {
            tracing::warn!(folder = %Path::new(folder).display(), variable = TEST_CGROUP, "a test-only cgroup is set");
        }
        Self(set.map_or_else(|| PathBuf::from(CGROUP), PathBuf::from))
    }

    /// The free bytes; None without a limit (a host, a test, cgroup v1).
    pub fn free(&self) -> io::Result<Option<u64>> {
        let read = |name: &str| std::fs::read_to_string(self.0.join(name));
        let limit = match read("memory.max") {
            Ok(limit) => limit,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if limit.trim() == "max" {
            return Ok(None);
        }
        let (current, stat) = (read("memory.current")?, read("memory.stat")?);
        // The kernel gives file pages back when memory runs out, but not those of a RAM disk (`shmem`).
        let pages = field(&stat, "file")?.saturating_sub(field(&stat, "shmem")?);
        let used = bytes(&current)?.saturating_sub(pages);
        Ok(Some(bytes(&limit)?.saturating_sub(used)))
    }
}

fn bytes(text: &str) -> io::Result<u64> {
    let invalid = |error| io::Error::new(io::ErrorKind::InvalidData, error);
    text.trim().parse().map_err(invalid)
}

fn field(stat: &str, name: &str) -> io::Result<u64> {
    let mut lines = stat.lines().filter_map(|line| line.split_once(' '));
    let value = lines.find_map(|(field, value)| (field == name).then_some(value));
    bytes(value.unwrap_or("0"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_free_memory_is_the_limit_less_what_the_kernel_cannot_take_back() {
        let folder =
            std::env::temp_dir().join(format!("supply-chain-cgroup-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&folder).unwrap();
        let write = |name: &str, text: &str| std::fs::write(folder.join(name), text).unwrap();
        let cgroup = Cgroup(folder.clone());
        assert_eq!(cgroup.free().unwrap(), None, "no cgroup v2 limit file");
        write("memory.max", "max\n");
        assert_eq!(cgroup.free().unwrap(), None);
        write("memory.max", "5000\n");
        assert!(cgroup.free().is_err(), "a limit and an unknown use");
        write("memory.current", "4000\n");
        write(
            "memory.stat",
            "anon 900\nfile 3000\nshmem 100\nfile_dirty 7\n",
        );
        assert_eq!(cgroup.free().unwrap(), Some(3900));
        write("memory.current", "9000\n");
        assert_eq!(cgroup.free().unwrap(), Some(0));
        write("memory.current", "many\n");
        assert!(cgroup.free().is_err());
        std::fs::remove_dir_all(folder).unwrap();
    }
}
