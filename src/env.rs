// The environment flags a Liaison report carries (korona-syndicate stage 4b): read-only probes
// of /sys and /proc that tell the site this box is not a plain kernel host. They are review
// only, never red (MASTER-LIAISON.md R5, lib.php KORONA_LIAISON_REVIEW_ENV). Nothing here is
// written or changed; every probe is a read.
//
// Each probe takes a root so a test can point it at a fake tree; flags() uses "/".

use std::fs;
use std::path::Path;

pub fn flags() -> Vec<String> {
	let root = Path::new("/");
	let mut out = Vec::new();
	if vm(root) {
		out.push("vm".into());
	}
	if container(root) {
		out.push("container".into());
	}
	if vfio(root) {
		out.push("vfio".into());
	}
	if sriov(root) {
		out.push("sriov".into());
	}
	if dpdk(root) {
		out.push("dpdk".into());
	}
	out
}

fn read(path: &Path) -> Option<String> {
	fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

// A hypervisor flag in /proc/cpuinfo is the direct signal. The DMI strings are the fallback
// for a guest whose CPU flags are masked.
fn vm(root: &Path) -> bool {
	if let Some(cpu) = read(&root.join("proc/cpuinfo")) {
		if cpu.lines().any(|line| {
			line.starts_with("flags") && line.split_whitespace().any(|f| f == "hypervisor")
		}) {
			return true;
		}
	}
	for name in ["sys_vendor", "product_name"] {
		if let Some(text) = read(&root.join(format!("sys/class/dmi/id/{name}"))) {
			let lower = text.to_lowercase();
			if ["qemu", "kvm", "xen", "vmware", "virtualbox", "bochs", "google", "amazon ec2"]
				.iter().any(|needle| lower.contains(needle))
			{
				return true;
			}
		}
	}
	false
}

fn container(root: &Path) -> bool {
	if root.join(".dockerenv").exists() || root.join("run/.containerenv").exists() {
		return true;
	}
	if let Some(cgroup) = read(&root.join("proc/1/cgroup")) {
		return cgroup.lines().any(|line| {
			["docker", "containerd", "kubepods", "libpod", "podman", "lxc"]
				.iter().any(|needle| line.contains(needle))
		});
	}
	false
}

// vfio-pci holding a PCI device: the driver directory holds BDF symlinks (0000:3b:00.0).
fn vfio(root: &Path) -> bool {
	let dir = root.join("sys/bus/pci/drivers/vfio-pci");
	let Ok(entries) = fs::read_dir(dir) else { return false };
	entries.flatten().any(|e| e.file_name().to_string_lossy().contains(':'))
}

// Any interface whose NIC reports more than 0 configured VFs.
fn sriov(root: &Path) -> bool {
	let Ok(nics) = fs::read_dir(root.join("sys/class/net")) else { return false };
	for nic in nics.flatten() {
		let numvfs = nic.path().join("device/sriov_numvfs");
		if let Some(text) = read(&numvfs) {
			if text.parse::<u32>().unwrap_or(0) > 0 {
				return true;
			}
		}
	}
	false
}

// DPDK needs hugepages, and a kernel host that does not use DPDK has none reserved. This is a
// review flag, not proof: a box that reserves hugepages for something else is flagged for a
// human look, which is exactly what a review flag is for.
fn dpdk(root: &Path) -> bool {
	if let Some(mem) = read(&root.join("proc/meminfo")) {
		for line in mem.lines() {
			if let Some(rest) = line.strip_prefix("HugePages_Total:") {
				return rest.trim().parse::<u64>().unwrap_or(0) > 0;
			}
		}
	}
	false
}

#[cfg(test)]
mod tests {
	use super::*;
	use std::fs;

	fn tree(dir: &Path, files: &[(&str, &str)]) {
		for (rel, body) in files {
			let path = dir.join(rel);
			fs::create_dir_all(path.parent().unwrap()).unwrap();
			fs::write(path, body).unwrap();
		}
	}

	#[test]
	fn a_plain_host_is_flagged_as_nothing() {
		let dir = std::env::temp_dir().join("korona-env-plain");
		fs::remove_dir_all(&dir).ok();
		tree(&dir, &[("proc/cpuinfo", "flags\t\t: fpu vme de pse\n"),
			("proc/meminfo", "HugePages_Total:       0\n"),
			("proc/1/cgroup", "0::/init.scope\n"),
			("sys/class/dmi/id/sys_vendor", "Supermicro\n"),
			("sys/class/net/eth0/device/sriov_numvfs", "0\n")]);
		assert!(flags_in(&dir).is_empty());
		fs::remove_dir_all(&dir).ok();
	}

	#[test]
	fn each_probe_fires_on_its_own_evidence() {
		let dir = std::env::temp_dir().join("korona-env-all");
		fs::remove_dir_all(&dir).ok();
		tree(&dir, &[("proc/cpuinfo", "flags\t\t: fpu hypervisor\n"),
			("proc/meminfo", "HugePages_Total:       8\n"),
			("proc/1/cgroup", "0::/kubepods/besteffort\n"),
			("sys/class/net/eth0/device/sriov_numvfs", "4\n")]);
		fs::create_dir_all(dir.join("sys/bus/pci/drivers/vfio-pci/0000:3b:00.0")).unwrap();
		let got = flags_in(&dir);
		assert_eq!(got, vec!["vm", "container", "vfio", "sriov", "dpdk"]);
		fs::remove_dir_all(&dir).ok();
	}

	#[test]
	fn a_dmi_string_flags_a_vm_without_cpu_flags() {
		let dir = std::env::temp_dir().join("korona-env-dmi");
		fs::remove_dir_all(&dir).ok();
		tree(&dir, &[("proc/cpuinfo", "flags\t\t: fpu vme\n"),
			("proc/meminfo", "HugePages_Total:       0\n"),
			("sys/class/dmi/id/sys_vendor", "QEMU\n")]);
		assert_eq!(flags_in(&dir), vec!["vm"]);
		fs::remove_dir_all(&dir).ok();
	}

	fn flags_in(root: &Path) -> Vec<String> {
		let mut out = Vec::new();
		if vm(root) {
			out.push("vm".into());
		}
		if container(root) {
			out.push("container".into());
		}
		if vfio(root) {
			out.push("vfio".into());
		}
		if sriov(root) {
			out.push("sriov".into());
		}
		if dpdk(root) {
			out.push("dpdk".into());
		}
		out
	}
}
