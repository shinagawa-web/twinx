use std::cmp::Ordering;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Exact,
    Prefix,
    Regex,
    Predicate,
    Named,
    Noname,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loc {
    pub name: Vec<u8>,
    pub kind: Kind,
}

impl Loc {
    pub fn new(kind: Kind, name: &str) -> Loc {
        Loc {
            name: name.as_bytes().to_vec(),
            kind,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    pub name: Vec<u8>,
    pub exact: Option<usize>,
    pub inclusive: Option<usize>,
    pub left: Option<Box<Node>>,
    pub right: Option<Box<Node>>,
    pub tree: Option<Box<Node>>,
}

impl Node {
    pub fn compared_len(&self) -> usize {
        let len = self.name.len();
        if len > 255 && crate::nginx_version::before("1.23") { len % 256 } else { len }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Duplicate {
    pub name: Vec<u8>,
    pub index: usize,
}

struct Queue {
    name: Vec<u8>,
    exact: Option<usize>,
    inclusive: Option<usize>,
    list: Vec<Queue>,
}

pub fn filename_cmp(s1: &[u8], s2: &[u8], n: usize) -> Ordering {
    for i in 0..n {
        let c1 = s1.get(i).copied().unwrap_or(0);
        let c2 = s2.get(i).copied().unwrap_or(0);
        if c1 == c2 {
            if c1 == 0 {
                return Ordering::Equal;
            }
            continue;
        }
        if c1 == 0 || c2 == 0 {
            return c1.cmp(&c2);
        }
        let c1 = if c1 == b'/' { 0 } else { c1 };
        let c2 = if c2 == b'/' { 0 } else { c2 };
        return c1.cmp(&c2);
    }
    Ordering::Equal
}

fn class(kind: Kind) -> u8 {
    match kind {
        Kind::Exact | Kind::Prefix => 0,
        Kind::Regex => 1,
        Kind::Predicate => 2,
        Kind::Named => 3,
        Kind::Noname => 4,
    }
}

pub fn cmp_locations(first: &Loc, second: &Loc) -> Ordering {
    let (a, b) = (class(first.kind), class(second.kind));
    if a != b {
        return a.cmp(&b);
    }
    match first.kind {
        Kind::Named => first.name.cmp(&second.name),
        Kind::Exact | Kind::Prefix => {
            let n = first.name.len().min(second.name.len()) + 1;
            let rc = filename_cmp(&first.name, &second.name, n);
            if rc == Ordering::Equal && first.kind == Kind::Prefix && second.kind == Kind::Exact {
                return Ordering::Greater;
            }
            if rc == Ordering::Equal && first.kind == Kind::Exact && second.kind == Kind::Prefix {
                return Ordering::Less;
            }
            rc
        }
        _ => Ordering::Equal,
    }
}

pub fn sort_locations(locs: &[Loc]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..locs.len()).collect();
    order.sort_by(|&i, &j| cmp_locations(&locs[i], &locs[j]));
    order
}

fn join_exact_locations(locs: &[Loc], order: &[usize]) -> Result<Vec<Queue>, Duplicate> {
    let mut out: Vec<Queue> = Vec::new();
    for &i in order {
        let loc = &locs[i];
        let (exact, inclusive) = match loc.kind {
            Kind::Exact => (Some(i), None),
            Kind::Prefix => (None, Some(i)),
            _ => continue,
        };
        if let Some(last) = out.last_mut()
            && last.name.len() == loc.name.len()
            && filename_cmp(&last.name, &loc.name, loc.name.len()) == Ordering::Equal
        {
            if (last.exact.is_some() && exact.is_some())
                || (last.inclusive.is_some() && inclusive.is_some())
            {
                return Err(Duplicate {
                    name: loc.name.clone(),
                    index: i,
                });
            }
            last.inclusive = inclusive;
            continue;
        }
        out.push(Queue {
            name: loc.name.clone(),
            exact,
            inclusive,
            list: Vec::new(),
        });
    }
    Ok(out)
}

fn create_locations_list(locations: &mut Vec<Queue>, mut q: usize) {
    while q + 1 < locations.len() {
        if locations[q].inclusive.is_none() {
            q += 1;
            continue;
        }
        let len = locations[q].name.len();
        let mut x = q + 1;
        while x < locations.len() {
            let lx = &locations[x].name;
            if len > lx.len()
                || filename_cmp(&locations[q].name, lx, len) != Ordering::Equal
            {
                break;
            }
            x += 1;
        }
        if x > q + 1 {
            let children: Vec<Queue> = locations.drain(q + 1..x).collect();
            let lq = &mut locations[q];
            lq.list = children;
            create_locations_list(&mut lq.list, 0);
        }
        q += 1;
    }
}

fn create_locations_tree(mut locations: Vec<Queue>, prefix: usize) -> Option<Box<Node>> {
    if locations.is_empty() {
        return None;
    }
    let middle = locations.len() / 2;
    let tail = locations.split_off(middle + 1);
    let lq = locations.pop()?;
    let len = lq.name.len() - prefix;
    Some(Box::new(Node {
        name: lq.name[prefix..].to_vec(),
        exact: lq.exact,
        inclusive: lq.inclusive,
        left: create_locations_tree(locations, prefix),
        right: create_locations_tree(tail, prefix),
        tree: create_locations_tree(lq.list, prefix + len),
    }))
}

pub fn build(locs: &[Loc]) -> Result<Option<Box<Node>>, Duplicate> {
    let order = sort_locations(locs);
    let mut queue = join_exact_locations(locs, &order)?;
    create_locations_list(&mut queue, 0);
    Ok(create_locations_tree(queue, 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shape(node: &Option<Box<Node>>) -> String {
        match node {
            None => "-".to_string(),
            Some(n) => {
                let mark = match (n.exact, n.inclusive) {
                    (Some(_), Some(_)) => "=^",
                    (Some(_), None) => "=",
                    _ => "^",
                };
                let mut s = format!("{}{}:{}", mark, String::from_utf8_lossy(&n.name), n.compared_len());
                if n.left.is_some() || n.right.is_some() || n.tree.is_some() {
                    s.push_str(&format!(
                        "(L{} R{} T{})",
                        shape(&n.left),
                        shape(&n.right),
                        shape(&n.tree)
                    ));
                }
                s
            }
        }
    }

    fn tree(locs: &[Loc]) -> String {
        shape(&build(locs).unwrap())
    }

    use Kind::*;

    #[test]
    fn single_root() {
        assert_eq!(tree(&[Loc::new(Prefix, "/")]), "^/:1");
    }

    #[test]
    fn empty_and_non_static() {
        assert_eq!(tree(&[]), "-");
        assert_eq!(tree(&[Loc::new(Regex, "\\.php$"), Loc::new(Named, "@x")]), "-");
    }

    #[test]
    fn sort_order() {
        let locs = [
            Loc::new(Named, "@b"),
            Loc::new(Regex, "z"),
            Loc::new(Prefix, "/a-"),
            Loc::new(Noname, ""),
            Loc::new(Prefix, "/a/"),
            Loc::new(Named, "@a"),
            Loc::new(Prefix, "/a"),
            Loc::new(Exact, "/a"),
            Loc::new(Regex, "y"),
            Loc::new(Predicate, ""),
        ];
        assert_eq!(sort_locations(&locs), vec![7, 6, 4, 2, 1, 8, 9, 5, 0, 3]);
    }

    #[test]
    fn exact_joined_with_prefix() {
        let locs = [Loc::new(Prefix, "/a"), Loc::new(Exact, "/a")];
        let root = build(&locs).unwrap().unwrap();
        assert_eq!(root.exact, Some(1));
        assert_eq!(root.inclusive, Some(0));
        assert_eq!(shape(&Some(root)), "=^/a:2");
    }

    #[test]
    fn duplicates() {
        let d = build(&[Loc::new(Prefix, "/a"), Loc::new(Prefix, "/a")]).unwrap_err();
        assert_eq!(d, Duplicate { name: b"/a".to_vec(), index: 1 });
        assert!(build(&[Loc::new(Exact, "/a"), Loc::new(Exact, "/a")]).is_err());
    }

    #[test]
    fn nested_prefixes() {
        let locs = [
            Loc::new(Prefix, "/"),
            Loc::new(Prefix, "/a"),
            Loc::new(Prefix, "/a/b"),
            Loc::new(Exact, "/c"),
        ];
        assert_eq!(tree(&locs), "^/:1(L- R- T=c:1(L^a:1(L- R- T^/b:2) R- T-))");
    }

    #[test]
    fn balanced_siblings() {
        let locs = [
            Loc::new(Prefix, "/a"),
            Loc::new(Prefix, "/b"),
            Loc::new(Prefix, "/c"),
            Loc::new(Prefix, "/d"),
            Loc::new(Prefix, "/e"),
        ];
        assert_eq!(
            tree(&locs),
            "^/c:2(L^/b:2(L^/a:2 R- T-) R^/e:2(L^/d:2 R- T-) T-)"
        );
    }

    #[test]
    fn exact_is_not_a_parent() {
        let locs = [Loc::new(Exact, "/a"), Loc::new(Prefix, "/ab")];
        assert_eq!(tree(&locs), "^/ab:3(L=/a:2 R- T-)");
    }

    #[test]
    fn slash_sorts_lowest() {
        let locs = [
            Loc::new(Prefix, "/x"),
            Loc::new(Prefix, "/x-"),
            Loc::new(Prefix, "/x/"),
        ];
        assert_eq!(tree(&locs), "^/x:2(L- R- T^-:1(L^/:1 R- T-))");
    }

    #[test]
    fn long_name_part_is_cut_before_1_23() {
        let long = format!("/{}", "a".repeat(300));
        let locs = [Loc::new(Prefix, &long), Loc::new(Prefix, &format!("{long}/b")), Loc::new(Prefix, "/")];
        for (minor, len) in [("1.18", 44), ("1.22", 44), ("1.23", 300), ("1.31", 300)] {
            let version = Some(crate::nginx_version::NginxVersion::find(minor).unwrap());
            let compared = |n: &Node| crate::nginx_version::with(version, || n.compared_len());
            let root = build(&locs).unwrap().unwrap();
            assert_eq!(compared(&root), 1, "{minor}");
            let child = root.tree.unwrap();
            assert_eq!(compared(&child), len, "{minor}");
            assert_eq!(child.name, "a".repeat(300).into_bytes(), "{minor}");
            let grandchild = child.tree.unwrap();
            assert_eq!((grandchild.name.clone(), compared(&grandchild)), (b"/b".to_vec(), 2), "{minor}");
        }
    }
}
