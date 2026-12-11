pub const MAX_EXPIRES: i64 = 2145916555;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum Enable { #[default] Off, Log, V1, On }

#[derive(Debug, Clone, PartialEq)]
pub struct Userid {
    pub enable: Enable,
    pub service: Option<u32>,
    pub name: String,
    pub domain: String,
    pub path: String,
    pub p3p: String,
    pub expires: i64,
    pub mark: u8,
    pub secure: bool,
    pub httponly: bool,
    pub samesite: Option<&'static str>,
}

impl Default for Userid {
    fn default() -> Userid {
        Userid { enable: Enable::Off, service: None, name: "uid".into(), domain: String::new(), path: "; path=/".into(), p3p: String::new(), expires: 0, mark: 0, secure: false, httponly: false, samesite: None }
    }
}

impl Userid {
    pub fn directive(&mut self, name: &str, args: &[String]) -> Result<(), String> {
        let value = args[0].as_str();
        match name {
            "userid" => self.enable = match value {
                "off" => Enable::Off, "log" => Enable::Log, "v1" => Enable::V1, "on" => Enable::On,
                _ => return Err(format!("invalid value \"{value}\"")),
            },
            "userid_service" => self.service = Some(value.parse().map_err(|_| "\"userid_service\" directive invalid number".to_string())?),
            "userid_name" => self.name = value.to_string(),
            "userid_domain" => self.domain = if value == "none" { String::new() } else { format!("; domain={value}") },
            "userid_path" => self.path = format!("; path={value}"),
            "userid_p3p" => self.p3p = if value == "none" { String::new() } else { value.to_string() },
            "userid_expires" => self.expires = match value {
                "max" => MAX_EXPIRES,
                "off" => 0,
                _ => crate::expires::parse_time(value).filter(|t| *t >= 0).ok_or("\"userid_expires\" directive invalid value")?,
            },
            "userid_mark" => self.mark = match value.as_bytes() {
                b"off" => 0,
                [c] if c.is_ascii_alphanumeric() || *c == b'=' => *c,
                _ => return Err("\"userid_mark\" directive value must be \"off\" or a single letter, digit or \"=\"".into()),
            },
            _ => {
                (self.secure, self.httponly, self.samesite) = (false, false, None);
                for a in crate::conf::bitmask::values(name, args)? {
                    match a.as_str() {
                        "off" => {}
                        "secure" => self.secure = true,
                        "httponly" => self.httponly = true,
                        "samesite=strict" => self.samesite = Some("strict"),
                        "samesite=lax" => self.samesite = Some("lax"),
                        "samesite=none" => self.samesite = Some("none"),
                        _ => return Err(format!("invalid value \"{a}\"")),
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conf(directives: &[(&str, &str)]) -> Userid {
        let mut u = Userid { enable: Enable::On, ..Userid::default() };
        for (name, value) in directives { u.directive(name, &value.split(' ').map(String::from).collect::<Vec<_>>()).unwrap() }
        u
    }

    #[test]
    fn directives_are_checked_as_nginx_does() {
        let mut u = Userid::default();
        let err = |u: &mut Userid, n: &str, v: &str| u.directive(n, &[v.to_string()]).unwrap_err();
        assert_eq!(err(&mut u, "userid", "yes"), "invalid value \"yes\"");
        assert_eq!(err(&mut u, "userid_mark", "ab"), "\"userid_mark\" directive value must be \"off\" or a single letter, digit or \"=\"");
        assert_eq!(err(&mut u, "userid_flags", "bad"), "invalid value \"bad\"");
        assert_eq!(err(&mut u, "userid_expires", "x"), "\"userid_expires\" directive invalid value");
        let u = conf(&[("userid_domain", "none"), ("userid_p3p", "none"), ("userid_service", "65534"), ("userid", "v1")]);
        assert_eq!((u.domain.as_str(), u.p3p.as_str(), u.service, u.enable), ("", "", Some(65534), Enable::V1));
    }
}
