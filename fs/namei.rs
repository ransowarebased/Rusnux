use alloc::string::{String, ToString};

pub fn absolute(path: &str, cwd: impl FnOnce() -> String) -> String {
    if path.is_empty() {
        return String::new();
    }
    let mut out = if path.starts_with('/') {
        String::new()
    } else {
        cwd()
    };
    for component in path.split('/') {
        match component {
            "" | "." => (),
            ".." => out.truncate(out.rfind('/').unwrap_or(0)),
            name => {
                if out != "/" {
                    out.push('/');
                }
                out.push_str(name);
            }
        }
    }
    if out.is_empty() {
        "/".to_string()
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn resolves_relative_components_and_clamps_at_root() {
        assert_eq!(absolute(".././x//y", || "/a/b".into()), "/a/x/y");
        assert_eq!(absolute("/../../z", || panic!()), "/z");
        assert_eq!(absolute("", || panic!()), "");
    }
}
