//! Command parsing: tokenization, a per-mode command trie with unique-
//! prefix abbreviation, context-sensitive `?` help, and IOS-style error
//! reporting with a caret under the first bad token.

use std::fmt;

/// A parsed command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Input {
    /// Raw input line (without newline).
    pub raw: String,
    /// Words (whitespace-separated).
    pub words: Vec<String>,
    /// `true` when the line ends with `?` (help request).
    pub help: bool,
    /// `Some(word)` when a word ends with `?` (prefix help request).
    pub prefix_help: Option<String>,
}

impl Input {
    /// Tokenizes a raw line.
    pub fn parse(line: &str) -> Input {
        let line = line.trim_end_matches(['\r', '\n']);
        // IOS: "?" as a whole word lists options; "wo?" completes on a
        // prefix. A "?" glued to a word makes that word a prefix query.
        let mut help = false;
        let mut prefix_help: Option<String> = None;
        let mut words: Vec<String> = Vec::new();
        for raw_word in line.split_whitespace() {
            if raw_word == "?" && words.is_empty() {
                // Leading "?" — help at the root.
                help = true;
                continue;
            }
            if raw_word == "?" {
                help = true;
                continue;
            }
            if let Some(stem) = raw_word.strip_suffix('?') {
                if !stem.is_empty() {
                    prefix_help = Some(stem.to_string());
                    words.push(stem.to_string());
                    continue;
                }
            }
            words.push(raw_word.to_string());
        }
        Input {
            raw: line.to_string(),
            words,
            help,
            prefix_help,
        }
    }

    /// Byte offset of the start of word `i` in the raw line.
    pub fn word_offset(&self, i: usize) -> usize {
        let mut pos = 0;
        let mut count = 0;
        for w in self.raw.split_whitespace() {
            let start = self.raw[pos..].find(w).map(|o| pos + o).unwrap_or(pos);
            if count == i {
                return start;
            }
            count += 1;
            pos = start + w.len();
        }
        self.raw.len()
    }
}

/// Parameter kinds accepted by command placeholders.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ParamKind {
    /// Interface name (fa0/1 ...).
    Interface,
    /// IPv4 address.
    Ipv4,
    Ipv6,
    /// Subnet mask (dotted).
    Mask,
    /// A single word.
    Word,
    /// An unsigned integer.
    Number,
    /// A VLAN list (1,3-5,all,add,remove,...).
    VlanList,
    /// Rest of the line (e.g. description text).
    Rest,
    /// Enable password/secret value.
    Secret,
}

impl ParamKind {
    /// Placeholder shown in help output, e.g. `<ip-address>`.
    pub fn placeholder(self) -> &'static str {
        match self {
            ParamKind::Interface => "<interface>",
            ParamKind::Ipv6 => "<ipv6-address>",
            ParamKind::Ipv4 => "<ip-address>",
            ParamKind::Mask => "<mask>",
            ParamKind::Word => "<word>",
            ParamKind::Number => "<0-999999>",
            ParamKind::VlanList => "<vlan-list>",
            ParamKind::Rest => "<text>",
            ParamKind::Secret => "<secret>",
        }
    }
}

/// One argument value bound during matching.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Arg {
    /// A matched literal (canonical spelling).
    Literal(String),
    /// A bound parameter value.
    Value(ParamKind, String),
}

impl Arg {
    /// The bound string value (literal or parameter).
    pub fn as_str(&self) -> &str {
        match self {
            Arg::Literal(s) => s,
            Arg::Value(_, s) => s,
        }
    }

    /// The value of a parameter of this kind, if present.
    pub fn get(&self, kind: ParamKind) -> Option<&str> {
        match self {
            Arg::Value(k, s) if *k == kind => Some(s),
            _ => None,
        }
    }
}

/// A node in the command trie.
#[derive(Default, Clone)]
pub struct Node {
    /// Literal children keyed by canonical lowercase keyword.
    pub literals: Vec<(String, Node)>,
    /// Parameter branches.
    pub params: Vec<(ParamKind, Node)>,
    /// Help text when this node completes a command.
    pub help: Option<String>,
    /// Handler id when this node completes a command.
    pub handler: Option<u16>,
}

impl Node {
    /// Adds a command: `pattern` is a sequence of literal keywords and
    /// `ParamKind` placeholders.
    pub fn add(&mut self, pattern: &[Token], help: &str, handler: u16) {
        let mut node = self;
        for token in pattern {
            node = match token {
                Token::Lit(word) => {
                    let word = word.to_ascii_lowercase();
                    match node.literals.iter().position(|(k, _)| *k == word) {
                        Some(i) => &mut node.literals[i].1,
                        None => {
                            node.literals.push((word, Node::default()));
                            let last = node.literals.len() - 1;
                            &mut node.literals[last].1
                        }
                    }
                }
                Token::Param(kind) => match node.params.iter().position(|(k, _)| *k == *kind) {
                    Some(i) => &mut node.params[i].1,
                    None => {
                        node.params.push((*kind, Node::default()));
                        let last = node.params.len() - 1;
                        &mut node.params[last].1
                    }
                },
            };
        }
        node.help = Some(help.to_string());
        node.handler = Some(handler);
    }

    /// The immediate options at this node: literal keywords and
    /// placeholders, sorted, for help rendering.
    pub fn options(&self) -> Vec<String> {
        let mut opts: Vec<String> = self.literals.iter().map(|(k, _)| k.clone()).collect();
        opts.extend(self.params.iter().map(|(k, _)| k.placeholder().to_string()));
        opts.sort();
        opts.dedup();
        opts
    }
}

/// A pattern token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Token {
    /// Literal keyword (matched case-insensitively with abbreviation).
    Lit(&'static str),
    /// Parameter placeholder.
    Param(ParamKind),
}

/// Result of matching a line against a command trie.
#[derive(Debug, PartialEq, Eq)]
pub enum Match {
    /// Full match with bound arguments.
    Full {
        /// Bound arguments in pattern order.
        args: Vec<Arg>,
        /// Handler id.
        handler: u16,
    },
    /// The line could continue with these options (incomplete command).
    Incomplete {
        /// Possible next tokens.
        options: Vec<String>,
    },
    /// No interpretation; the caret goes under word `bad_word`.
    Invalid {
        /// Index of the first word that could not match.
        bad_word: usize,
        /// Possible tokens at the parent position (for context).
        options: Vec<String>,
    },
    /// The prefix is ambiguous between several keywords.
    Ambiguous {
        /// Index of the ambiguous word.
        bad_word: usize,
    },
}

/// Matches `words` against the trie.
pub fn match_command(root: &Node, words: &[String]) -> Match {
    let mut node = root;
    let mut args: Vec<Arg> = Vec::new();
    for (i, word) in words.iter().enumerate() {
        let lw = word.to_ascii_lowercase();
        // Literal candidates with unique-prefix resolution.
        let literal_hits: Vec<&(String, Node)> = node
            .literals
            .iter()
            .filter(|(k, _)| k.starts_with(&lw))
            .collect();
        let exact = literal_hits.iter().any(|(k, _)| *k == lw);
        let literal_hit = if exact {
            literal_hits.iter().find(|(k, _)| *k == lw).copied()
        } else if literal_hits.len() == 1 {
            Some(literal_hits[0])
        } else if literal_hits.len() > 1 {
            return Match::Ambiguous { bad_word: i };
        } else {
            None
        };

        // Parameter candidates (first matching kind wins; IOS resolves
        // ambiguity by position and our tables avoid overlapping param
        // kinds at the same node).
        let param_hit = node
            .params
            .iter()
            .find(|(kind, _)| valid_for(*kind, word))
            .map(|(kind, child)| (*kind, child));

        match (literal_hit, param_hit) {
            // Prefer a literal keyword over a parameter (e.g. "all" is a
            // keyword in vlan lists, not a free word).
            (Some((keyword, l)), _) => {
                args.push(Arg::Literal(keyword.to_string()));
                node = l;
            }
            (None, Some((kind, p))) => {
                if kind == ParamKind::Rest {
                    args.push(Arg::Value(kind, words[i..].join(" ")));
                    node = p;
                    break;
                }
                args.push(Arg::Value(kind, word.clone()));
                node = p;
            }
            (None, None) => {
                return Match::Invalid {
                    bad_word: i,
                    options: node.options(),
                };
            }
        }
    }
    if let Some(handler) = node.handler {
        Match::Full { args, handler }
    } else {
        Match::Incomplete {
            options: node.options(),
        }
    }
}

/// Validates `word` against a parameter kind (syntax check only).
pub fn valid_for(kind: ParamKind, word: &str) -> bool {
    match kind {
        ParamKind::Interface => {
            word.contains('/') || word.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        }
        ParamKind::Ipv6 => word.parse::<std::net::Ipv6Addr>().is_ok(),
        ParamKind::Ipv4 => parse_ipv4(word).is_some(),
        ParamKind::Mask => parse_ipv4(word).is_some(),
        ParamKind::Word => !word.is_empty() && !word.contains(char::is_whitespace),
        ParamKind::Number => word.parse::<u32>().is_ok(),
        ParamKind::VlanList => !word.is_empty(),
        ParamKind::Rest => true,
        ParamKind::Secret => true,
    }
}

/// Parses dotted-quad IPv4 (strict: 4 octets, 0-255).
pub fn parse_ipv4(s: &str) -> Option<std::net::Ipv4Addr> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut octets = [0u8; 4];
    for (i, p) in parts.iter().enumerate() {
        if p.is_empty() || p.len() > 3 || !p.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        octets[i] = p.parse().ok()?;
    }
    Some(std::net::Ipv4Addr::from(octets))
}

/// Renders IOS "invalid input" with a caret under word `bad_word`:
/// ```text
/// sw0(config)# ip adres 1.2.3.4
///                    ^
/// % Invalid input detected at '^' marker.
/// ```
pub fn invalid_input_marker(prompt: &str, raw: &str, bad_word: usize) -> String {
    let input = Input::parse(raw);
    let offset = input.word_offset(bad_word);
    let pad: String = prompt.chars().map(|_| ' ').collect();
    let caret_pad = format!("{}{}", pad, " ".repeat(offset));
    format!("{prompt}{raw}\n{caret_pad}^\n% Invalid input detected at '^' marker.")
}

/// Renders an error as IOS does for incomplete commands.
pub const INCOMPLETE: &str = "% Incomplete command.";

impl fmt::Display for Arg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_trie() -> Node {
        let mut root = Node::default();
        root.add(
            &[Token::Lit("show"), Token::Lit("version")],
            "show version",
            1,
        );
        root.add(
            &[
                Token::Lit("show"),
                Token::Lit("ip"),
                Token::Lit("interface"),
                Token::Lit("brief"),
            ],
            "brief",
            2,
        );
        root.add(
            &[Token::Lit("show"), Token::Lit("ip"), Token::Lit("route")],
            "route",
            3,
        );
        root.add(
            &[Token::Lit("interface"), Token::Param(ParamKind::Interface)],
            "enter interface",
            4,
        );
        root.add(
            &[
                Token::Lit("ip"),
                Token::Lit("route"),
                Token::Param(ParamKind::Ipv4),
                Token::Param(ParamKind::Mask),
                Token::Param(ParamKind::Ipv4),
            ],
            "static route",
            5,
        );
        root
    }

    #[test]
    fn exact_and_abbreviated_literals() {
        let t = test_trie();
        let m = match_command(&t, &["show".into(), "version".into()]);
        assert_eq!(
            m,
            Match::Full {
                args: vec![Arg::Literal("show".into()), Arg::Literal("version".into())],
                handler: 1
            }
        );
        // "sh" and "ver" abbreviations.
        let m = match_command(&t, &["sh".into(), "ver".into()]);
        assert_eq!(
            m,
            Match::Full {
                args: vec![Arg::Literal("show".into()), Arg::Literal("version".into())],
                handler: 1
            }
        );
    }

    #[test]
    fn ambiguous_abbreviation_rejected() {
        let t = test_trie();
        // "s" matches both "show" and ... in this trie only "show" and the
        // param "ip route" (ip is literal). "s" is unique here.
        let m = match_command(&t, &["s".into(), "v".into()]);
        assert!(matches!(m, Match::Full { handler: 1, .. }));
        // Make it ambiguous: "i" prefixes "interface" and "ip".
        let m = match_command(&t, &["i".into()]);
        assert!(matches!(m, Match::Ambiguous { .. }));
    }

    #[test]
    fn params_bind() {
        let t = test_trie();
        let m = match_command(&t, &["interface".into(), "fa0/1".into()]);
        assert_eq!(
            m,
            Match::Full {
                args: vec![
                    Arg::Literal("interface".into()),
                    Arg::Value(ParamKind::Interface, "fa0/1".into())
                ],
                handler: 4,
            }
        );
        // Invalid IP in a route.
        let m = match_command(
            &t,
            &[
                "ip".into(),
                "route".into(),
                "10.0.0.0".into(),
                "255.0.0.0".into(),
                "10.1.1".into(),
            ],
        );
        assert!(matches!(m, Match::Invalid { bad_word: 4, .. }));
    }

    #[test]
    fn incomplete_reports_options() {
        let t = test_trie();
        let m = match_command(&t, &["show".into()]);
        match m {
            Match::Incomplete { options } => {
                assert!(options.contains(&"version".to_string()));
                assert!(options.contains(&"ip".to_string()));
            }
            other => panic!("expected incomplete, got {other:?}"),
        }
    }

    #[test]
    fn caret_lands_under_bad_word() {
        let out = invalid_input_marker("sw> ", "ip adres 1.2.3.4", 1);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[0], "sw> ip adres 1.2.3.4");
        let caret = lines[1];
        // "sw> " is 4 chars; "adres" starts at offset 3 in the raw line.
        assert_eq!(caret.chars().position(|c| c == '^'), Some(7));
    }

    #[test]
    fn ipv4_parsing_is_strict() {
        assert!(parse_ipv4("10.0.0.1").is_some());
        assert!(parse_ipv4("256.0.0.1").is_none());
        assert!(parse_ipv4("10.1").is_none());
        assert!(parse_ipv4("10.0.0.").is_none());
        assert!(parse_ipv4("a.b.c.d").is_none());
    }
}
