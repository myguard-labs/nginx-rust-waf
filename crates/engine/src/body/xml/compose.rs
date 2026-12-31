// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The converter of libmodsecurity 3.0.19 makes one character of a letter and the mark
//! after it in two of the encodings. These are the pairs that it was seen to make.
//! Not all of them are canonical compositions of Unicode.

/// What an encoding composes.
pub(super) struct Marks {
    /// A mark, the letters that take it, and the characters that they make, in the
    /// same order.
    pairs: &'static [(char, &'static str, &'static str)],
    /// Whether a composed character can take another mark.
    again: bool,
}

/// windows-1255, Hebrew.
pub(super) const HEBREW: Marks = Marks {
    pairs: &[
        ('\u{5b4}', "\u{5d9}", "\u{fb1d}"),
        ('\u{5b7}', "\u{5d0}\u{5f2}", "\u{fb2e}\u{fb1f}"),
        ('\u{5b8}', "\u{5d0}", "\u{fb2f}"),
        ('\u{5b9}', "\u{5d5}", "\u{fb4b}"),
        (
            '\u{5bc}',
            "\u{5d0}\u{5d1}\u{5d2}\u{5d3}\u{5d4}\u{5d5}\u{5d6}\u{5d8}\u{5d9}\u{5da}\u{5db}\u{5dc}\u{5de}\u{5e0}\u{5e1}\u{5e3}\u{5e4}\u{5e6}\u{5e7}\u{5e8}\u{5e9}\u{5ea}\u{fb2a}\u{fb2b}",
            "\u{fb30}\u{fb31}\u{fb32}\u{fb33}\u{fb34}\u{fb35}\u{fb36}\u{fb38}\u{fb39}\u{fb3a}\u{fb3b}\u{fb3c}\u{fb3e}\u{fb40}\u{fb41}\u{fb43}\u{fb44}\u{fb46}\u{fb47}\u{fb48}\u{fb49}\u{fb4a}\u{fb2c}\u{fb2d}",
        ),
        (
            '\u{5bf}',
            "\u{5d1}\u{5db}\u{5e4}",
            "\u{fb4c}\u{fb4d}\u{fb4e}",
        ),
        ('\u{5c1}', "\u{5e9}\u{fb49}", "\u{fb2a}\u{fb2c}"),
        ('\u{5c2}', "\u{5e9}\u{fb49}", "\u{fb2b}\u{fb2d}"),
    ],
    again: true,
};

/// windows-1258, Vietnamese.
pub(super) const VIETNAMESE: Marks = Marks {
    pairs: &[
        (
            '\u{300}',
            "AEINOUWYaeinouwy\u{a8}ÂÊÔÜâêôüĂăƠơƯư",
            "ÀÈÌǸÒÙ\u{1e80}\u{1ef2}àèìǹòù\u{1e81}\u{1ef3}\u{1fed}\u{1ea6}\u{1ec0}\u{1ed2}Ǜ\u{1ea7}\u{1ec1}\u{1ed3}ǜ\u{1eb0}\u{1eb1}\u{1edc}\u{1edd}\u{1eea}\u{1eeb}",
        ),
        (
            '\u{301}',
            "ACEGIKLMNOPRSUWYZacegiklmnoprsuwyz\u{a8}ÂÅÆÇÊÏÔØÜâåæçêïôøüĂăƠơƯư",
            "ÁĆÉǴÍ\u{1e30}Ĺ\u{1e3e}ŃÓ\u{1e54}ŔŚÚ\u{1e82}ÝŹáćéǵí\u{1e31}ĺ\u{1e3f}ńó\u{1e55}ŕśú\u{1e83}ýź\u{385}\u{1ea4}ǺǼ\u{1e08}\u{1ebe}\u{1e2e}\u{1ed0}ǾǗ\u{1ea5}ǻǽ\u{1e09}\u{1ebf}\u{1e2f}\u{1ed1}ǿǘ\u{1eae}\u{1eaf}\u{1eda}\u{1edb}\u{1ee8}\u{1ee9}",
        ),
        (
            '\u{303}',
            "AEINOUVYaeinouvyÂÊÓÔÖÚâêóôöúĂăƠơƯư",
            "Ã\u{1ebc}ĨÑÕŨ\u{1e7c}\u{1ef8}ã\u{1ebd}ĩñõũ\u{1e7d}\u{1ef9}\u{1eaa}\u{1ec4}\u{1e4c}\u{1ed6}\u{1e4e}\u{1e78}\u{1eab}\u{1ec5}\u{1e4d}\u{1ed7}\u{1e4f}\u{1e79}\u{1eb4}\u{1eb5}\u{1ee0}\u{1ee1}\u{1eee}\u{1eef}",
        ),
        (
            '\u{309}',
            "AEIOUYaeiouyÂÊÔâêôĂăƠơƯư",
            "\u{1ea2}\u{1eba}\u{1ec8}\u{1ece}\u{1ee6}\u{1ef6}\u{1ea3}\u{1ebb}\u{1ec9}\u{1ecf}\u{1ee7}\u{1ef7}\u{1ea8}\u{1ec2}\u{1ed4}\u{1ea9}\u{1ec3}\u{1ed5}\u{1eb2}\u{1eb3}\u{1ede}\u{1edf}\u{1eec}\u{1eed}",
        ),
        (
            '\u{323}',
            "ABDEHIKLMNORSTUVWYZabdehiklmnorstuvwyzÂÊÔâêôĂăƠơƯư",
            "\u{1ea0}\u{1e04}\u{1e0c}\u{1eb8}\u{1e24}\u{1eca}\u{1e32}\u{1e36}\u{1e42}\u{1e46}\u{1ecc}\u{1e5a}\u{1e62}\u{1e6c}\u{1ee4}\u{1e7e}\u{1e88}\u{1ef4}\u{1e92}\u{1ea1}\u{1e05}\u{1e0d}\u{1eb9}\u{1e25}\u{1ecb}\u{1e33}\u{1e37}\u{1e43}\u{1e47}\u{1ecd}\u{1e5b}\u{1e63}\u{1e6d}\u{1ee5}\u{1e7f}\u{1e89}\u{1ef5}\u{1e93}\u{1eac}\u{1ec6}\u{1ed8}\u{1ead}\u{1ec7}\u{1ed9}\u{1eb6}\u{1eb7}\u{1ee2}\u{1ee3}\u{1ef0}\u{1ef1}",
        ),
    ],
    again: false,
};

impl Marks {
    fn is_mark(&self, c: char) -> bool {
        // The marks are in order, and most characters are not between them.
        let between =
            |&(first, ..): &(char, _, _), &(last, ..): &(char, _, _)| (first..=last).contains(&c);
        matches!((self.pairs.first(), self.pairs.last()), (Some(a), Some(b)) if between(a, b))
            && self.pairs.iter().any(|&(mark, ..)| mark == c)
    }

    fn join(&self, letter: char, mark: char) -> Option<char> {
        let &(_, letters, composed) = self.pairs.iter().find(|&&(m, ..)| m == mark)?;
        let at = letters.chars().position(|l| l == letter)?;
        composed.chars().nth(at)
    }

    /// The text with its marks composed. It is never longer.
    pub(super) fn compose(&self, text: String) -> String {
        let Some(first) = text.find(|c| self.is_mark(c)) else {
            return text;
        };
        let mut out = String::with_capacity(text.len());
        out.push_str(&text[..first]);
        let mut open = true;
        for c in text[first..].chars() {
            if open
                && self.is_mark(c)
                && let Some(joined) = out.chars().next_back().and_then(|l| self.join(l, c))
            {
                out.pop();
                out.push(joined);
                open = self.again;
            } else {
                out.push(c);
                open = true;
            }
        }
        out
    }
}
