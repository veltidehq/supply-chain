//! Reads a PDF of Typst back for the tests: the size, the fonts and the text of each page, as a person sees it.

use std::{collections::HashMap, io::Read};

use flate2::read::ZlibDecoder;

/// What one `q … Q` block of a page draws: a run of text, or a filled shape, which has no font.
#[derive(Clone, Debug, PartialEq)]
pub struct Drawn {
    pub text: String,
    pub font: String,
    pub size: f64,
    /// The fill colour, as `#1A1A1A`.
    pub ink: String,
}

pub struct Page {
    /// Width and height in points.
    pub size: (f64, f64),
    /// Without any space, as each run of a line is on its own in the file.
    pub text: String,
    pub fonts: Vec<String>,
    /// In the order of the file.
    pub drawn: Vec<Drawn>,
}

pub fn squeezed(text: &str) -> String {
    text.split_whitespace().collect()
}

fn find(bytes: &[u8], what: &[u8]) -> Option<usize> {
    bytes.windows(what.len()).position(|part| part == what)
}

/// The number after `name`, for example of `/Contents 577 0 R`.
fn number(object: &str, name: &str) -> Option<usize> {
    let rest = object.split_once(name)?.1.trim_start();
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

struct Objects<'a>(HashMap<usize, &'a [u8]>);

impl<'a> Objects<'a> {
    fn new(mut bytes: &'a [u8]) -> Self {
        let mut objects = HashMap::new();
        while let Some(at) = find(bytes, b" 0 obj\n") {
            let head = &bytes[..at];
            let digits = head.iter().rev().take_while(|byte| byte.is_ascii_digit());
            let id = String::from_utf8_lossy(&head[at - digits.count()..]).parse();
            let body = &bytes[at + 7..];
            let end = find(body, b"\nendobj").unwrap();
            objects.insert(id.unwrap(), &body[..end]);
            bytes = &body[end..];
        }
        Self(objects)
    }

    fn head(&self, id: usize) -> String {
        let object = self.0[&id];
        let end = find(object, b"\nstream").unwrap_or(object.len());
        String::from_utf8_lossy(&object[..end]).into_owned()
    }

    fn stream(&self, id: usize) -> Vec<u8> {
        let object = self.0[&id];
        let start = find(object, b"stream\n").unwrap() + 7;
        let mut content = Vec::new();
        ZlibDecoder::new(&object[start..])
            .read_to_end(&mut content)
            .unwrap();
        content
    }

    /// The characters of the glyphs of a font.
    fn characters(&self, font: usize) -> HashMap<u16, String> {
        let map = self.stream(number(&self.head(font), "/ToUnicode").unwrap());
        let mut characters = HashMap::new();
        for line in String::from_utf8_lossy(&map).lines() {
            let hex: Vec<&str> = line
                .split(['<', '>', ' '])
                .filter(|hex| !hex.is_empty())
                .collect();
            if let [glyph, text] = hex[..]
                && let (4, Ok(glyph), Ok(text)) = (
                    glyph.len(),
                    u16::from_str_radix(glyph, 16),
                    hex::decode(text),
                )
            {
                let units: Vec<u16> = text
                    .chunks(2)
                    .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                    .collect();
                characters.insert(glyph, String::from_utf16_lossy(&units));
            }
        }
        characters
    }
}

/// The bytes of a literal string and where it ends; `content` starts after its `(`.
fn literal(content: &[u8]) -> (Vec<u8>, usize) {
    let (mut bytes, mut at, mut open) = (Vec::new(), 0, 0);
    loop {
        match content[at] {
            b')' if open == 0 => return (bytes, at + 1),
            // Parentheses in pairs need no escape.
            paren @ (b'(' | b')') => {
                open += if paren == b'(' { 1 } else { -1 };
                bytes.push(paren);
            }
            b'\\' => {
                at += 1;
                let escaped = content[at];
                bytes.push(match escaped {
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    b'b' => 8,
                    b'f' => 12,
                    b'0'..=b'7' => {
                        let octal = String::from_utf8_lossy(&content[at..at + 3]).into_owned();
                        at += 2;
                        u8::from_str_radix(&octal, 8).unwrap()
                    }
                    other => other,
                });
            }
            other => bytes.push(other),
        }
        at += 1;
    }
}

/// The fill colour of the last `r g b scn` in `content`.
fn ink(content: &str) -> String {
    let before = content
        .rsplit_once(" scn")
        .map_or("0 0 0", |(before, _)| before);
    let mut parts: Vec<f64> = (before.split_whitespace().rev().take(3))
        .map(|part| part.parse().unwrap())
        .collect();
    parts.reverse();
    let hex = parts
        .iter()
        .map(|part| format!("{:02X}", (part * 255.0).round() as u8));
    format!("#{}", hex.collect::<String>())
}

pub fn pages(pdf: &[u8]) -> Vec<Page> {
    let objects = Objects::new(pdf);
    let mut ids: Vec<usize> = objects.0.keys().copied().collect();
    ids.sort_unstable();
    let heads = ids.iter().map(|id| objects.head(*id));
    let pages = heads.filter(|head| head.starts_with("<</Type/Page/"));
    pages.map(|head| page(&objects, &head)).collect()
}

fn page(objects: &Objects<'_>, head: &str) -> Page {
    let size = head.split_once("/MediaBox[0 0 ").unwrap().1;
    let mut size = size
        .split([' ', ']'])
        .map(|side| side.parse().unwrap_or(0.0));
    let resources = objects.head(number(head, "/Resources").unwrap());
    let fonts = resources.split_once("/Font<<").unwrap().1;
    let fonts = fonts.split_once(">>").unwrap().0;
    let mut names = Vec::new();
    let mut faces = HashMap::new();
    let mut characters = HashMap::new();
    for font in fonts.split('/').filter(|font| !font.is_empty()) {
        let mut parts = font.split(' ');
        let (name, id) = (
            parts.next().unwrap(),
            parts.next().unwrap().parse().unwrap(),
        );
        let base = objects.head(id);
        let base = base.split_once("/BaseFont/").unwrap().1;
        let face = base.split(['/', '+']).nth(1).unwrap().to_owned();
        faces.insert(name.to_owned(), face.clone());
        names.push(face);
        characters.insert(name.to_owned(), objects.characters(id));
    }
    let content = objects.stream(number(head, "/Contents").unwrap());
    let (mut text, mut font, mut at) = (String::new(), String::new(), 0);
    let (mut drawn, mut block, mut said, mut size_of) = (Vec::new(), 0, 0, 0.0);
    while at < content.len() {
        // The properties of marked content can hold strings too, which are no glyphs.
        if content[at..].starts_with(b"<<") {
            at += find(&content[at..], b">>").unwrap() + 2;
            continue;
        }
        if content[at..].starts_with(b"\nq ") {
            (block, said) = (at, text.len());
        }
        let shown = content[at..].starts_with(b"\nET");
        if shown || content[at..].starts_with(b"\nf\n") {
            drawn.push(Drawn {
                text: text[said..].to_owned(),
                font: if shown {
                    faces[&font].clone()
                } else {
                    String::new()
                },
                size: if shown { size_of } else { 0.0 },
                ink: ink(&String::from_utf8_lossy(&content[block..at])),
            });
            said = text.len();
        }
        if content[at..].starts_with(b"/f") {
            let name = content[at + 1..]
                .iter()
                .take_while(|byte| byte.is_ascii_alphanumeric());
            font = String::from_utf8(name.copied().collect()).unwrap();
            let rest = String::from_utf8_lossy(&content[at + font.len() + 1..at + 30]).into_owned();
            size_of = rest.split_whitespace().next().unwrap().parse().unwrap();
        }
        if content[at] == b'(' {
            let (glyphs, length) = literal(&content[at + 1..]);
            for glyph in glyphs.chunks(2) {
                let glyph = u16::from_be_bytes([glyph[0], glyph[1]]);
                text.push_str(&characters[&font][&glyph]);
            }
            at += length;
        }
        at += 1;
    }
    Page {
        size: (size.next().unwrap(), size.next().unwrap()),
        text: squeezed(&text),
        fonts: names,
        drawn,
    }
}
