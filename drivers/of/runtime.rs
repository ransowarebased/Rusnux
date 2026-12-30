use alloc::string::String;
use alloc::vec::Vec;
pub use rusnux_of::kobj::OfKobjOps;

struct KernelOfKobjOps;

impl OfKobjOps for KernelOfKobjOps {
    fn driver_init(&self) {
        crate::device::driver_init();
    }
    fn add_device(
        &self,
        name: String,
        parent: String,
        bus: &'static str,
        env: Vec<String>,
    ) -> Option<String> {
        crate::device::device_add(crate::device::Device {
            name,
            parent,
            subsystem: crate::device::Subsystem::Bus(bus),
            node: None,
            env,
        })
        .ok()
    }
    fn create_blob(&self, path: &str, mode: u32, data: &'static [u8]) {
        let _ = crate::vfs::sysfs::create_blob(path, mode, data);
    }
    fn create_attr(&self, path: &str, value: &str) {
        let _ = crate::vfs::sysfs::create_attr(path, value);
    }
    fn create_link(&self, path: &str, target: &str) {
        let _ = crate::vfs::sysfs::create_link(path, target);
    }
    fn create_dt_dir(&self, path: &str, dt: crate::fdt::FdtNode<'static>) {
        let _ = crate::vfs::sysfs::create_dt_dir(path, dt);
    }
}

/// Publishes the firmware device tree under `/sys`. Only the first call has an effect.
pub fn publish_firmware_tree(blob: &'static [u8]) {
    rusnux_of::kobj::publish_firmware_tree(blob, &KernelOfKobjOps);
}
