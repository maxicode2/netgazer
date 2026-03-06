use crate::scan::target::Protocol;
use std::cmp::{max, min};

pub type Sockets = Vec<(Option<Vec<Protocol>>, Option<Vec<(u16, u16)>>)>;

#[derive(Debug)]
pub enum Item {
    Probe {
        name: String,
        sockets: Sockets,
        payload: Vec<u8>,
    },
    Match {
        name: String,
        protocols: Option<Vec<Protocol>>,
        service: String,
        regex: String,
    },
}

peg::parser! {
    pub grammar parser() for str {
        rule eol() = "\n" / "\r\n"
        rule _ = quiet!{([' ' | '\t'] / ";"[^ '\n']* &("\n" / ![_]))*}
        rule __ = quiet!{([' ' | '\t' | '\r' | '\n'] / ";"[^ '\n']* ("\n" / ![_]))*}

        pub rule main() -> Vec<Item>
            = "version" _ "1" _ eol() __ body:(item() ** (eol() __)) __ ![_] { body }

        rule item() -> Item
            = "probe" _ name:ident() _ sockets:sockets() _ payload:data() _ { Item::Probe { name: name.to_string(), sockets, payload } }
            / "match" _ name:ident() _ protocols:_mask(<protocol()>) _ service:ident() _ regex:regex() _ { Item::Match { name: name.to_string(), protocols, service: service.to_string(), regex } }

        rule ident() -> &'input str
            = $(['a'..='z' | 'A'..='Z' | '0'..='9' | '-']+)

        rule protocol() -> Protocol
            = "tcp" { Protocol::TCP }
        rule portnum() -> u16
            = n:$(['0'..='9']+) {? n.parse().or(Err("port number")) }
        rule portrange() -> (u16, u16)
            = x:portnum() {? Ok((x, x)) } / (a:portnum() _ "-" _ b:portnum() {? Ok((min(a, b), max(a, b))) })
        rule sockets() -> Sockets
            = (proto:_mask(<protocol()>) "/" port:_mask(<portrange()>) { (proto, port) }) ** (_ "," _)

        rule _mask<T>(r: rule<T>) -> Option<Vec<T>>
            = "*" { None } / ("{" l:r() ** (_ "," _) "}" { Some(l) }) / x:r() { Some(vec![x]) }

        rule data() -> Vec<u8>
            = hex_str()
            / s:lit_str() { s.into_bytes() }

        rule hex_str() -> Vec<u8>
            = quiet!{"x\"" hex:([ '0'..='9' | 'a'..='f' | 'A'..='F' ] ** _) "\"" {?
                let (bytes, []) = hex.as_chunks::<2>() else { return Err("hex string not byte aligned") };
                Ok(bytes.iter().map(|&[a, b]| ((a.to_digit(16).unwrap() as u8) << 4) | b.to_digit(16).unwrap() as u8).collect())
            }}
            / expected!("hex string")

        rule lit_str() -> String
            = quiet!{"s\"" s:(
                "\\" char:['"' | '\\' | 'n' | 'r' | 't'] {
                    match char {
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        _ => char,
                    }
                }
                / [^ '"' | '\\']
            )* "\"" { String::from_iter(s) }}
            / expected!("string literal")

        rule regex() -> String
            // TODO: support string literals
            = regex_str()

        rule regex_str() -> String
            = quiet!{"r/" s:("//" { "/" } / $[^ '/'])* "/" {?
                let s = s.join("");
                regex_syntax::Parser::new().parse(&*s)
                    .map(|_| s)
                    .map_err(|x| "invalid regular expression")
            }}
            / expected!("valid regular expression")
    }
}
