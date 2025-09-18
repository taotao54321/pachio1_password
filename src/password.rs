//! パスワード文字列関連。

use arrayvec::ArrayVec;
use num_enum::{IntoPrimitive, TryFromPrimitive};

/// パスワード。
#[derive(Clone, Debug, Eq, Hash, PartialEq, PartialOrd)]
pub struct Password {
    chars: [PasswordChar; 16],
}

impl Password {
    pub const fn new(chars: [PasswordChar; 16]) -> Self {
        Self { chars }
    }

    pub const fn chars(&self) -> [PasswordChar; 16] {
        self.chars
    }

    /// 等価なパスワードの集合 (自身を含む) を辞書順で列挙する。
    pub fn equivalents(&self) -> PasswordEquivalents {
        PasswordEquivalents::new(self.chars)
    }
}

impl std::str::FromStr for Password {
    type Err = PasswordParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut it = s.chars();

        let chars: ArrayVec<char, 16> = it.by_ref().take(16).collect();
        if !chars.is_full() || it.next().is_some() {
            return Err(PasswordParseError::invalid_len());
        }

        let chars: ArrayVec<PasswordChar, 16> = chars
            .into_iter()
            .enumerate()
            .map(|(i, ch)| {
                PasswordChar::from_char(ch).ok_or_else(|| PasswordParseError::invalid_char(i, ch))
            })
            .collect::<Result<_, _>>()?;
        let chars = chars.into_inner().unwrap();

        Ok(Self::new(chars))
    }
}

impl std::fmt::Display for Password {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for ch in &self.chars {
            ch.fmt(f)?;
        }

        Ok(())
    }
}

/// 等価なパスワードを内部値の辞書順で列挙するイテレーター。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PasswordEquivalents {
    idxs: [u8; 16],
    chars: [PasswordChar; 16],
    finished: bool,
}

impl PasswordEquivalents {
    fn new(chars: [PasswordChar; 16]) -> Self {
        let chars = chars.map(|ch| ch.equivalents()[0]);

        Self {
            idxs: [0; 16],
            chars,
            finished: false,
        }
    }
}

impl Iterator for PasswordEquivalents {
    type Item = Password;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }

        let res = Password::new(self.chars);

        // 末尾からインデックスをインクリメントする。
        for i in (0..16).rev() {
            let equivs = self.chars[i].equivalents();
            let k = equivs.len() as u8;

            self.idxs[i] += 1;
            if self.idxs[i] < k {
                self.chars[i] = equivs[usize::from(self.idxs[i])];
                break;
            } else {
                if i == 0 {
                    self.finished = true;
                    break;
                }
                self.idxs[i] = 0;
                self.chars[i] = equivs[0];
            }
        }

        Some(res)
    }
}

impl std::iter::FusedIterator for PasswordEquivalents {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PasswordParseError {
    kind: ParseErrorKind,
}

impl PasswordParseError {
    fn invalid_len() -> Self {
        Self {
            kind: ParseErrorKind::InvalidLen,
        }
    }

    fn invalid_char(idx: usize, ch: char) -> Self {
        Self {
            kind: ParseErrorKind::InvalidChar { idx, ch },
        }
    }
}

impl std::fmt::Display for PasswordParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.kind {
            ParseErrorKind::InvalidLen => f.write_str("password string must have 16 chars"),
            ParseErrorKind::InvalidChar { idx, ch } => {
                write!(f, "invalid password char '{ch}' at index {idx}")
            }
        }
    }
}

impl std::error::Error for PasswordParseError {}

#[derive(Clone, Debug, Eq, PartialEq)]
enum ParseErrorKind {
    InvalidLen,
    InvalidChar { idx: usize, ch: char },
}

/// パスワード文字。
#[repr(u8)]
#[derive(
    Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, IntoPrimitive, TryFromPrimitive,
)]
pub enum PasswordChar {
    // (*) 付きの文字は正規パスワードには現れず、入力時は正規パスワード文字の代替となる。
    // 後ろに正規の文字を付記している。
    Space = 0x20, // (*) HiraWa

    Digit0 = 0x30, // (*) HiraBu
    Digit1 = 0x31, // (*) HiraBe
    Digit2 = 0x32, // (*) HiraBo
    Digit3 = 0x33, // (*) HiraPa
    Digit4 = 0x34, // (*) HiraPi
    Digit5 = 0x35, // (*) HiraPu
    Digit6 = 0x36, // (*) HiraPe
    Digit7 = 0x37, // (*) HiraPo
    Digit8 = 0x38, // (*) HiraA
    Digit9 = 0x39, // (*) HiraI

    HiraGa = 0x61,
    HiraGi = 0x62,
    HiraGu = 0x63,
    HiraGe = 0x64,
    HiraGo = 0x65,
    HiraZa = 0x66,
    HiraZi = 0x67,
    HiraZu = 0x68,
    HiraZe = 0x69,
    HiraZo = 0x6A,
    HiraDa = 0x6B,
    HiraDi = 0x6C, // (*) HiraDe
    HiraDu = 0x6D, // (*) HiraDo
    HiraDe = 0x6E,
    HiraDo = 0x6F,
    HiraBa = 0x70,
    HiraBi = 0x71,
    HiraBu = 0x72,
    HiraBe = 0x73,
    HiraBo = 0x74,
    HiraPa = 0x75,
    HiraPi = 0x76,
    HiraPu = 0x77,
    HiraPe = 0x78,
    HiraPo = 0x79,

    JaPeriod = 0xA1,         // (*) HiraRo
    JaQuotationOpen = 0xA2,  // (*) HiraWa
    JaQuotationClose = 0xA3, // (*) HiraGa
    JaComma = 0xA4,          // (*) HiraGi

    HiraWo = 0xA6, // (*) HiraGe

    HiraXya = 0xAC, // (*) HiraZo
    HiraXyu = 0xAD, // (*) HiraDa
    HiraXyo = 0xAE, // (*) HiraDe
    HiraXtu = 0xAF, // (*) HiraDo

    HiraA = 0xB1,
    HiraI = 0xB2,
    HiraU = 0xB3,
    HiraE = 0xB4,
    HiraO = 0xB5, // (*) HiraKa
    HiraKa = 0xB6,
    HiraKi = 0xB7,
    HiraKu = 0xB8,
    HiraKe = 0xB9,
    HiraKo = 0xBA,
    HiraSa = 0xBB,
    HiraSi = 0xBC,
    HiraSu = 0xBD,
    HiraSe = 0xBE,
    HiraSo = 0xBF,
    HiraTa = 0xC0,
    HiraTi = 0xC1,
    HiraTu = 0xC2,
    HiraTe = 0xC3,
    HiraTo = 0xC4,
    HiraNa = 0xC5,
    HiraNi = 0xC6,
    HiraNu = 0xC7, // (*) HiraNo
    HiraNe = 0xC8, // (*) HiraHa
    HiraNo = 0xC9,
    HiraHa = 0xCA,
    HiraHi = 0xCB,
    HiraHu = 0xCC,
    HiraHe = 0xCD,
    HiraHo = 0xCE,
    HiraMa = 0xCF,
    HiraMi = 0xD0,
    HiraMu = 0xD1,
    HiraMe = 0xD2,
    HiraMo = 0xD3,
    HiraYa = 0xD4,
    HiraYu = 0xD5,
    HiraYo = 0xD6,
    HiraRa = 0xD7,
    HiraRi = 0xD8,
    HiraRu = 0xD9,
    HiraRe = 0xDA,
    HiraRo = 0xDB,
    HiraWa = 0xDC,
    HiraN = 0xDD, // (*) HiraGa
}

impl PasswordChar {
    pub fn from_u8(b: u8) -> Option<Self> {
        Self::try_from(b).ok()
    }

    pub const fn from_char(ch: char) -> Option<Self> {
        match ch {
            ' ' | '　' => Some(Self::Space),

            '0' | '０' => Some(Self::Digit0),
            '1' | '１' => Some(Self::Digit1),
            '2' | '２' => Some(Self::Digit2),
            '3' | '３' => Some(Self::Digit3),
            '4' | '４' => Some(Self::Digit4),
            '5' | '５' => Some(Self::Digit5),
            '6' | '６' => Some(Self::Digit6),
            '7' | '７' => Some(Self::Digit7),
            '8' | '８' => Some(Self::Digit8),
            '9' | '９' => Some(Self::Digit9),

            'が' => Some(Self::HiraGa),
            'ぎ' => Some(Self::HiraGi),
            'ぐ' => Some(Self::HiraGu),
            'げ' => Some(Self::HiraGe),
            'ご' => Some(Self::HiraGo),
            'ざ' => Some(Self::HiraZa),
            'じ' => Some(Self::HiraZi),
            'ず' => Some(Self::HiraZu),
            'ぜ' => Some(Self::HiraZe),
            'ぞ' => Some(Self::HiraZo),
            'だ' => Some(Self::HiraDa),
            'ぢ' => Some(Self::HiraDi),
            'づ' => Some(Self::HiraDu),
            'で' => Some(Self::HiraDe),
            'ど' => Some(Self::HiraDo),
            'ば' => Some(Self::HiraBa),
            'び' => Some(Self::HiraBi),
            'ぶ' => Some(Self::HiraBu),
            'べ' => Some(Self::HiraBe),
            'ぼ' => Some(Self::HiraBo),
            'ぱ' => Some(Self::HiraPa),
            'ぴ' => Some(Self::HiraPi),
            'ぷ' => Some(Self::HiraPu),
            'ぺ' => Some(Self::HiraPe),
            'ぽ' => Some(Self::HiraPo),

            '。' => Some(Self::JaPeriod),
            '「' => Some(Self::JaQuotationOpen),
            '」' => Some(Self::JaQuotationClose),
            '、' => Some(Self::JaComma),

            'を' => Some(Self::HiraWo),

            'ゃ' => Some(Self::HiraXya),
            'ゅ' => Some(Self::HiraXyu),
            'ょ' => Some(Self::HiraXyo),
            'っ' => Some(Self::HiraXtu),

            'あ' => Some(Self::HiraA),
            'い' => Some(Self::HiraI),
            'う' => Some(Self::HiraU),
            'え' => Some(Self::HiraE),
            'お' => Some(Self::HiraO),
            'か' => Some(Self::HiraKa),
            'き' => Some(Self::HiraKi),
            'く' => Some(Self::HiraKu),
            'け' => Some(Self::HiraKe),
            'こ' => Some(Self::HiraKo),
            'さ' => Some(Self::HiraSa),
            'し' => Some(Self::HiraSi),
            'す' => Some(Self::HiraSu),
            'せ' => Some(Self::HiraSe),
            'そ' => Some(Self::HiraSo),
            'た' => Some(Self::HiraTa),
            'ち' => Some(Self::HiraTi),
            'つ' => Some(Self::HiraTu),
            'て' => Some(Self::HiraTe),
            'と' => Some(Self::HiraTo),
            'な' => Some(Self::HiraNa),
            'に' => Some(Self::HiraNi),
            'ぬ' => Some(Self::HiraNu),
            'ね' => Some(Self::HiraNe),
            'の' => Some(Self::HiraNo),
            'は' => Some(Self::HiraHa),
            'ひ' => Some(Self::HiraHi),
            'ふ' => Some(Self::HiraHu),
            'へ' => Some(Self::HiraHe),
            'ほ' => Some(Self::HiraHo),
            'ま' => Some(Self::HiraMa),
            'み' => Some(Self::HiraMi),
            'む' => Some(Self::HiraMu),
            'め' => Some(Self::HiraMe),
            'も' => Some(Self::HiraMo),
            'や' => Some(Self::HiraYa),
            'ゆ' => Some(Self::HiraYu),
            'よ' => Some(Self::HiraYo),
            'ら' => Some(Self::HiraRa),
            'り' => Some(Self::HiraRi),
            'る' => Some(Self::HiraRu),
            'れ' => Some(Self::HiraRe),
            'ろ' => Some(Self::HiraRo),
            'わ' => Some(Self::HiraWa),
            'ん' => Some(Self::HiraN),

            _ => None,
        }
    }

    pub fn to_u8(self) -> u8 {
        u8::from(self)
    }

    pub const fn to_char(self) -> char {
        match self {
            Self::Space => '　',

            Self::Digit0 => '０',
            Self::Digit1 => '１',
            Self::Digit2 => '２',
            Self::Digit3 => '３',
            Self::Digit4 => '４',
            Self::Digit5 => '５',
            Self::Digit6 => '６',
            Self::Digit7 => '７',
            Self::Digit8 => '８',
            Self::Digit9 => '９',

            Self::HiraGa => 'が',
            Self::HiraGi => 'ぎ',
            Self::HiraGu => 'ぐ',
            Self::HiraGe => 'げ',
            Self::HiraGo => 'ご',
            Self::HiraZa => 'ざ',
            Self::HiraZi => 'じ',
            Self::HiraZu => 'ず',
            Self::HiraZe => 'ぜ',
            Self::HiraZo => 'ぞ',
            Self::HiraDa => 'だ',
            Self::HiraDi => 'ぢ',
            Self::HiraDu => 'づ',
            Self::HiraDe => 'で',
            Self::HiraDo => 'ど',
            Self::HiraBa => 'ば',
            Self::HiraBi => 'び',
            Self::HiraBu => 'ぶ',
            Self::HiraBe => 'べ',
            Self::HiraBo => 'ぼ',
            Self::HiraPa => 'ぱ',
            Self::HiraPi => 'ぴ',
            Self::HiraPu => 'ぷ',
            Self::HiraPe => 'ぺ',
            Self::HiraPo => 'ぽ',

            Self::JaPeriod => '。',
            Self::JaQuotationOpen => '「',
            Self::JaQuotationClose => '」',
            Self::JaComma => '、',

            Self::HiraWo => 'を',

            Self::HiraXya => 'ゃ',
            Self::HiraXyu => 'ゅ',
            Self::HiraXyo => 'ょ',
            Self::HiraXtu => 'っ',

            Self::HiraA => 'あ',
            Self::HiraI => 'い',
            Self::HiraU => 'う',
            Self::HiraE => 'え',
            Self::HiraO => 'お',
            Self::HiraKa => 'か',
            Self::HiraKi => 'き',
            Self::HiraKu => 'く',
            Self::HiraKe => 'け',
            Self::HiraKo => 'こ',
            Self::HiraSa => 'さ',
            Self::HiraSi => 'し',
            Self::HiraSu => 'す',
            Self::HiraSe => 'せ',
            Self::HiraSo => 'そ',
            Self::HiraTa => 'た',
            Self::HiraTi => 'ち',
            Self::HiraTu => 'つ',
            Self::HiraTe => 'て',
            Self::HiraTo => 'と',
            Self::HiraNa => 'な',
            Self::HiraNi => 'に',
            Self::HiraNu => 'ぬ',
            Self::HiraNe => 'ね',
            Self::HiraNo => 'の',
            Self::HiraHa => 'は',
            Self::HiraHi => 'ひ',
            Self::HiraHu => 'ふ',
            Self::HiraHe => 'へ',
            Self::HiraHo => 'ほ',
            Self::HiraMa => 'ま',
            Self::HiraMi => 'み',
            Self::HiraMu => 'む',
            Self::HiraMe => 'め',
            Self::HiraMo => 'も',
            Self::HiraYa => 'や',
            Self::HiraYu => 'ゆ',
            Self::HiraYo => 'よ',
            Self::HiraRa => 'ら',
            Self::HiraRi => 'り',
            Self::HiraRu => 'る',
            Self::HiraRe => 'れ',
            Self::HiraRo => 'ろ',
            Self::HiraWa => 'わ',
            Self::HiraN => 'ん',
        }
    }

    /// 全てのパスワード文字を昇順で返す。
    pub fn iter(
    ) -> impl DoubleEndedIterator<Item = Self> + ExactSizeIterator + std::iter::FusedIterator + Clone
    {
        [
            Self::Space,
            Self::Digit0,
            Self::Digit1,
            Self::Digit2,
            Self::Digit3,
            Self::Digit4,
            Self::Digit5,
            Self::Digit6,
            Self::Digit7,
            Self::Digit8,
            Self::Digit9,
            Self::HiraGa,
            Self::HiraGi,
            Self::HiraGu,
            Self::HiraGe,
            Self::HiraGo,
            Self::HiraZa,
            Self::HiraZi,
            Self::HiraZu,
            Self::HiraZe,
            Self::HiraZo,
            Self::HiraDa,
            Self::HiraDi,
            Self::HiraDu,
            Self::HiraDe,
            Self::HiraDo,
            Self::HiraBa,
            Self::HiraBi,
            Self::HiraBu,
            Self::HiraBe,
            Self::HiraBo,
            Self::HiraPa,
            Self::HiraPi,
            Self::HiraPu,
            Self::HiraPe,
            Self::HiraPo,
            Self::JaPeriod,
            Self::JaQuotationOpen,
            Self::JaQuotationClose,
            Self::JaComma,
            Self::HiraWo,
            Self::HiraXya,
            Self::HiraXyu,
            Self::HiraXyo,
            Self::HiraXtu,
            Self::HiraA,
            Self::HiraI,
            Self::HiraU,
            Self::HiraE,
            Self::HiraO,
            Self::HiraKa,
            Self::HiraKi,
            Self::HiraKu,
            Self::HiraKe,
            Self::HiraKo,
            Self::HiraSa,
            Self::HiraSi,
            Self::HiraSu,
            Self::HiraSe,
            Self::HiraSo,
            Self::HiraTa,
            Self::HiraTi,
            Self::HiraTu,
            Self::HiraTe,
            Self::HiraTo,
            Self::HiraNa,
            Self::HiraNi,
            Self::HiraNu,
            Self::HiraNe,
            Self::HiraNo,
            Self::HiraHa,
            Self::HiraHi,
            Self::HiraHu,
            Self::HiraHe,
            Self::HiraHo,
            Self::HiraMa,
            Self::HiraMi,
            Self::HiraMu,
            Self::HiraMe,
            Self::HiraMo,
            Self::HiraYa,
            Self::HiraYu,
            Self::HiraYo,
            Self::HiraRa,
            Self::HiraRi,
            Self::HiraRu,
            Self::HiraRe,
            Self::HiraRo,
            Self::HiraWa,
            Self::HiraN,
        ]
        .into_iter()
    }

    /// 対応する正規のパスワード文字を返す。
    pub const fn normalize(self) -> Self {
        match self {
            Self::Space => Self::HiraWa,

            Self::Digit0 => Self::HiraBu,
            Self::Digit1 => Self::HiraBe,
            Self::Digit2 => Self::HiraBo,
            Self::Digit3 => Self::HiraPa,
            Self::Digit4 => Self::HiraPi,
            Self::Digit5 => Self::HiraPu,
            Self::Digit6 => Self::HiraPe,
            Self::Digit7 => Self::HiraPo,
            Self::Digit8 => Self::HiraA,
            Self::Digit9 => Self::HiraI,

            Self::HiraDi => Self::HiraDe,
            Self::HiraDu => Self::HiraDo,

            Self::JaPeriod => Self::HiraRo,
            Self::JaQuotationOpen => Self::HiraWa,
            Self::JaQuotationClose => Self::HiraGa,
            Self::JaComma => Self::HiraGi,

            Self::HiraWo => Self::HiraGe,

            Self::HiraXya => Self::HiraZo,
            Self::HiraXyu => Self::HiraDa,
            Self::HiraXyo => Self::HiraDe,
            Self::HiraXtu => Self::HiraDo,

            Self::HiraO => Self::HiraKa,

            Self::HiraNu => Self::HiraNo,
            Self::HiraNe => Self::HiraHa,

            Self::HiraN => Self::HiraGa,

            _ => self,
        }
    }

    /// 正規のパスワード文字かどうかを返す。
    pub fn is_normalized(self) -> bool {
        self.normalize() == self
    }

    /// 等価な文字の集合 (自身を含む) を内部値の昇順で返す。
    pub const fn equivalents(self) -> &'static [Self] {
        match self {
            Self::Space | Self::JaQuotationOpen | Self::HiraWa => {
                &[Self::Space, Self::JaQuotationOpen, Self::HiraWa]
            }

            Self::Digit0 | Self::HiraBu => &[Self::Digit0, Self::HiraBu],
            Self::Digit1 | Self::HiraBe => &[Self::Digit1, Self::HiraBe],
            Self::Digit2 | Self::HiraBo => &[Self::Digit2, Self::HiraBo],
            Self::Digit3 | Self::HiraPa => &[Self::Digit3, Self::HiraPa],
            Self::Digit4 | Self::HiraPi => &[Self::Digit4, Self::HiraPi],
            Self::Digit5 | Self::HiraPu => &[Self::Digit5, Self::HiraPu],
            Self::Digit6 | Self::HiraPe => &[Self::Digit6, Self::HiraPe],
            Self::Digit7 | Self::HiraPo => &[Self::Digit7, Self::HiraPo],
            Self::Digit8 | Self::HiraA => &[Self::Digit8, Self::HiraA],
            Self::Digit9 | Self::HiraI => &[Self::Digit9, Self::HiraI],

            Self::HiraGa | Self::JaQuotationClose | Self::HiraN => {
                &[Self::HiraGa, Self::JaQuotationClose, Self::HiraN]
            }
            Self::HiraGi | Self::JaComma => &[Self::HiraGi, Self::JaComma],
            Self::HiraGu => &[Self::HiraGu],
            Self::HiraGe | Self::HiraWo => &[Self::HiraGe, Self::HiraWo],
            Self::HiraGo => &[Self::HiraGo],
            Self::HiraZa => &[Self::HiraZa],
            Self::HiraZi => &[Self::HiraZi],
            Self::HiraZu => &[Self::HiraZu],
            Self::HiraZe => &[Self::HiraZe],
            Self::HiraZo | Self::HiraXya => &[Self::HiraZo, Self::HiraXya],
            Self::HiraDa | Self::HiraXyu => &[Self::HiraDa, Self::HiraXyu],
            Self::HiraDi | Self::HiraDe | Self::HiraXyo => {
                &[Self::HiraDi, Self::HiraDe, Self::HiraXyo]
            }
            Self::HiraDu | Self::HiraDo | Self::HiraXtu => {
                &[Self::HiraDu, Self::HiraDo, Self::HiraXtu]
            }
            Self::HiraBa => &[Self::HiraBa],
            Self::HiraBi => &[Self::HiraBi],

            Self::JaPeriod | Self::HiraRo => &[Self::JaPeriod, Self::HiraRo],

            Self::HiraU => &[Self::HiraU],
            Self::HiraE => &[Self::HiraE],
            Self::HiraO | Self::HiraKa => &[Self::HiraO, Self::HiraKa],

            Self::HiraKi => &[Self::HiraKi],
            Self::HiraKu => &[Self::HiraKu],
            Self::HiraKe => &[Self::HiraKe],
            Self::HiraKo => &[Self::HiraKo],
            Self::HiraSa => &[Self::HiraSa],
            Self::HiraSi => &[Self::HiraSi],
            Self::HiraSu => &[Self::HiraSu],
            Self::HiraSe => &[Self::HiraSe],
            Self::HiraSo => &[Self::HiraSo],
            Self::HiraTa => &[Self::HiraTa],
            Self::HiraTi => &[Self::HiraTi],
            Self::HiraTu => &[Self::HiraTu],
            Self::HiraTe => &[Self::HiraTe],
            Self::HiraTo => &[Self::HiraTo],
            Self::HiraNa => &[Self::HiraNa],
            Self::HiraNi => &[Self::HiraNi],
            Self::HiraNu | Self::HiraNo => &[Self::HiraNu, Self::HiraNo],
            Self::HiraNe | Self::HiraHa => &[Self::HiraNe, Self::HiraHa],
            Self::HiraHi => &[Self::HiraHi],
            Self::HiraHu => &[Self::HiraHu],
            Self::HiraHe => &[Self::HiraHe],
            Self::HiraHo => &[Self::HiraHo],
            Self::HiraMa => &[Self::HiraMa],
            Self::HiraMi => &[Self::HiraMi],
            Self::HiraMu => &[Self::HiraMu],
            Self::HiraMe => &[Self::HiraMe],
            Self::HiraMo => &[Self::HiraMo],
            Self::HiraYa => &[Self::HiraYa],
            Self::HiraYu => &[Self::HiraYu],
            Self::HiraYo => &[Self::HiraYo],
            Self::HiraRa => &[Self::HiraRa],
            Self::HiraRi => &[Self::HiraRi],
            Self::HiraRu => &[Self::HiraRu],
            Self::HiraRe => &[Self::HiraRe],
        }
    }
}

impl TryFrom<char> for PasswordChar {
    type Error = PasswordCharParseError;

    fn try_from(ch: char) -> Result<Self, Self::Error> {
        Self::from_char(ch).ok_or_else(|| PasswordCharParseError::invalid_char(ch))
    }
}

impl std::str::FromStr for PasswordChar {
    type Err = PasswordCharParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut chars = s.chars();

        match (chars.next(), chars.next()) {
            (None, _) => Err(PasswordCharParseError::empty_str()),
            (Some(ch), None) => Self::try_from(ch),
            _ => Err(PasswordCharParseError::too_many_chars()),
        }
    }
}

impl std::fmt::Display for PasswordChar {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use std::fmt::Write as _;

        f.write_char(self.to_char())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PasswordCharParseError {
    kind: CharParseErrorKind,
}

impl PasswordCharParseError {
    const fn empty_str() -> Self {
        Self {
            kind: CharParseErrorKind::EmptyStr,
        }
    }

    const fn too_many_chars() -> Self {
        Self {
            kind: CharParseErrorKind::TooManyChars,
        }
    }

    const fn invalid_char(ch: char) -> Self {
        Self {
            kind: CharParseErrorKind::InvalidChar(ch),
        }
    }
}

impl std::fmt::Display for PasswordCharParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.kind {
            CharParseErrorKind::EmptyStr => f.write_str("string is empty"),
            CharParseErrorKind::TooManyChars => f.write_str("string has too many chars"),
            CharParseErrorKind::InvalidChar(ch) => write!(f, "invalid char: '{ch}'"),
        }
    }
}

impl std::error::Error for PasswordCharParseError {}

#[derive(Clone, Debug, Eq, PartialEq)]
enum CharParseErrorKind {
    EmptyStr,
    TooManyChars,
    InvalidChar(char),
}

#[cfg(test)]
mod tests {
    use itertools::assert_equal;

    use super::*;

    fn parse_password(s: impl AsRef<str>) -> Password {
        s.as_ref().parse().unwrap()
    }

    #[test]
    fn test_password_equivalents() {
        let password = parse_password("かまととぶりつこみいはあぷろぐれ");

        assert_equal(
            password.equivalents(),
            [
                "おまとと０りつこみ９ね８５。ぐれ",
                "おまとと０りつこみ９ね８５ろぐれ",
                "おまとと０りつこみ９ね８ぷ。ぐれ",
                "おまとと０りつこみ９ね８ぷろぐれ",
                "おまとと０りつこみ９ねあ５。ぐれ",
                "おまとと０りつこみ９ねあ５ろぐれ",
                "おまとと０りつこみ９ねあぷ。ぐれ",
                "おまとと０りつこみ９ねあぷろぐれ",
                "おまとと０りつこみ９は８５。ぐれ",
                "おまとと０りつこみ９は８５ろぐれ",
                "おまとと０りつこみ９は８ぷ。ぐれ",
                "おまとと０りつこみ９は８ぷろぐれ",
                "おまとと０りつこみ９はあ５。ぐれ",
                "おまとと０りつこみ９はあ５ろぐれ",
                "おまとと０りつこみ９はあぷ。ぐれ",
                "おまとと０りつこみ９はあぷろぐれ",
                "おまとと０りつこみいね８５。ぐれ",
                "おまとと０りつこみいね８５ろぐれ",
                "おまとと０りつこみいね８ぷ。ぐれ",
                "おまとと０りつこみいね８ぷろぐれ",
                "おまとと０りつこみいねあ５。ぐれ",
                "おまとと０りつこみいねあ５ろぐれ",
                "おまとと０りつこみいねあぷ。ぐれ",
                "おまとと０りつこみいねあぷろぐれ",
                "おまとと０りつこみいは８５。ぐれ",
                "おまとと０りつこみいは８５ろぐれ",
                "おまとと０りつこみいは８ぷ。ぐれ",
                "おまとと０りつこみいは８ぷろぐれ",
                "おまとと０りつこみいはあ５。ぐれ",
                "おまとと０りつこみいはあ５ろぐれ",
                "おまとと０りつこみいはあぷ。ぐれ",
                "おまとと０りつこみいはあぷろぐれ",
                "おまととぶりつこみ９ね８５。ぐれ",
                "おまととぶりつこみ９ね８５ろぐれ",
                "おまととぶりつこみ９ね８ぷ。ぐれ",
                "おまととぶりつこみ９ね８ぷろぐれ",
                "おまととぶりつこみ９ねあ５。ぐれ",
                "おまととぶりつこみ９ねあ５ろぐれ",
                "おまととぶりつこみ９ねあぷ。ぐれ",
                "おまととぶりつこみ９ねあぷろぐれ",
                "おまととぶりつこみ９は８５。ぐれ",
                "おまととぶりつこみ９は８５ろぐれ",
                "おまととぶりつこみ９は８ぷ。ぐれ",
                "おまととぶりつこみ９は８ぷろぐれ",
                "おまととぶりつこみ９はあ５。ぐれ",
                "おまととぶりつこみ９はあ５ろぐれ",
                "おまととぶりつこみ９はあぷ。ぐれ",
                "おまととぶりつこみ９はあぷろぐれ",
                "おまととぶりつこみいね８５。ぐれ",
                "おまととぶりつこみいね８５ろぐれ",
                "おまととぶりつこみいね８ぷ。ぐれ",
                "おまととぶりつこみいね８ぷろぐれ",
                "おまととぶりつこみいねあ５。ぐれ",
                "おまととぶりつこみいねあ５ろぐれ",
                "おまととぶりつこみいねあぷ。ぐれ",
                "おまととぶりつこみいねあぷろぐれ",
                "おまととぶりつこみいは８５。ぐれ",
                "おまととぶりつこみいは８５ろぐれ",
                "おまととぶりつこみいは８ぷ。ぐれ",
                "おまととぶりつこみいは８ぷろぐれ",
                "おまととぶりつこみいはあ５。ぐれ",
                "おまととぶりつこみいはあ５ろぐれ",
                "おまととぶりつこみいはあぷ。ぐれ",
                "おまととぶりつこみいはあぷろぐれ",
                "かまとと０りつこみ９ね８５。ぐれ",
                "かまとと０りつこみ９ね８５ろぐれ",
                "かまとと０りつこみ９ね８ぷ。ぐれ",
                "かまとと０りつこみ９ね８ぷろぐれ",
                "かまとと０りつこみ９ねあ５。ぐれ",
                "かまとと０りつこみ９ねあ５ろぐれ",
                "かまとと０りつこみ９ねあぷ。ぐれ",
                "かまとと０りつこみ９ねあぷろぐれ",
                "かまとと０りつこみ９は８５。ぐれ",
                "かまとと０りつこみ９は８５ろぐれ",
                "かまとと０りつこみ９は８ぷ。ぐれ",
                "かまとと０りつこみ９は８ぷろぐれ",
                "かまとと０りつこみ９はあ５。ぐれ",
                "かまとと０りつこみ９はあ５ろぐれ",
                "かまとと０りつこみ９はあぷ。ぐれ",
                "かまとと０りつこみ９はあぷろぐれ",
                "かまとと０りつこみいね８５。ぐれ",
                "かまとと０りつこみいね８５ろぐれ",
                "かまとと０りつこみいね８ぷ。ぐれ",
                "かまとと０りつこみいね８ぷろぐれ",
                "かまとと０りつこみいねあ５。ぐれ",
                "かまとと０りつこみいねあ５ろぐれ",
                "かまとと０りつこみいねあぷ。ぐれ",
                "かまとと０りつこみいねあぷろぐれ",
                "かまとと０りつこみいは８５。ぐれ",
                "かまとと０りつこみいは８５ろぐれ",
                "かまとと０りつこみいは８ぷ。ぐれ",
                "かまとと０りつこみいは８ぷろぐれ",
                "かまとと０りつこみいはあ５。ぐれ",
                "かまとと０りつこみいはあ５ろぐれ",
                "かまとと０りつこみいはあぷ。ぐれ",
                "かまとと０りつこみいはあぷろぐれ",
                "かまととぶりつこみ９ね８５。ぐれ",
                "かまととぶりつこみ９ね８５ろぐれ",
                "かまととぶりつこみ９ね８ぷ。ぐれ",
                "かまととぶりつこみ９ね８ぷろぐれ",
                "かまととぶりつこみ９ねあ５。ぐれ",
                "かまととぶりつこみ９ねあ５ろぐれ",
                "かまととぶりつこみ９ねあぷ。ぐれ",
                "かまととぶりつこみ９ねあぷろぐれ",
                "かまととぶりつこみ９は８５。ぐれ",
                "かまととぶりつこみ９は８５ろぐれ",
                "かまととぶりつこみ９は８ぷ。ぐれ",
                "かまととぶりつこみ９は８ぷろぐれ",
                "かまととぶりつこみ９はあ５。ぐれ",
                "かまととぶりつこみ９はあ５ろぐれ",
                "かまととぶりつこみ９はあぷ。ぐれ",
                "かまととぶりつこみ９はあぷろぐれ",
                "かまととぶりつこみいね８５。ぐれ",
                "かまととぶりつこみいね８５ろぐれ",
                "かまととぶりつこみいね８ぷ。ぐれ",
                "かまととぶりつこみいね８ぷろぐれ",
                "かまととぶりつこみいねあ５。ぐれ",
                "かまととぶりつこみいねあ５ろぐれ",
                "かまととぶりつこみいねあぷ。ぐれ",
                "かまととぶりつこみいねあぷろぐれ",
                "かまととぶりつこみいは８５。ぐれ",
                "かまととぶりつこみいは８５ろぐれ",
                "かまととぶりつこみいは８ぷ。ぐれ",
                "かまととぶりつこみいは８ぷろぐれ",
                "かまととぶりつこみいはあ５。ぐれ",
                "かまととぶりつこみいはあ５ろぐれ",
                "かまととぶりつこみいはあぷ。ぐれ",
                "かまととぶりつこみいはあぷろぐれ",
            ]
            .iter()
            .map(parse_password),
        );
    }

    #[test]
    fn test_char_equivalents() {
        for ch in PasswordChar::iter() {
            let norm = ch.normalize();
            let equivs = ch.equivalents();
            assert_eq!(norm.normalize(), norm);
            assert!(equivs.contains(&ch));
            assert!(equivs.contains(&norm));
        }
    }
}
