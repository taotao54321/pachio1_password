use serde::{Deserialize, Serialize};

use crate::bounded::impl_bounded_uint;
use crate::password::PasswordChar;

/// パスワードに記録されるゲーム状態 (暗号鍵を含む)。
///
/// 各フィールドは固有のビット長を持つ。
///
/// ロード時は値域チェックが行われないので、ビット長の範囲内であれば任意の値が許される。
#[derive(Clone, Debug, Eq, Hash, PartialEq, Deserialize, Serialize)]
pub struct GameState {
    /// 運命数 (6-bit)。正規の値は `1..=6`。
    pub fortune_number: FortuneNumber,

    /// 得点 (24-bit)。正規の値は 6 桁 packed BCD。
    pub score: Score,

    /// 総打ち止め回数 (8-bit)。
    pub total_win_count: u8,

    /// 現在の面における打ち止め回数 (6-bit)。
    pub stage_win_count: StageWinCount,

    /// ゲームオーバー回数 (7-bit)。
    pub gameover_count: GameoverCount,

    /// 現在の面 (3-bit)。正規の値は `1..=7`。
    pub stage: Stage,

    /// 持ち玉 (24-bit)。正規の値は 6 桁 packed BCD。
    pub hand_ball_count: HandBallCount,

    /// 残機 (3-bit, プレイ中の自機を含まない)。
    pub life: Life,

    /// 暗号鍵。
    ///
    /// 8-bit だが、値に制限がある。有効値は以下の通り:
    ///
    /// * `0x00..=0x3F`
    /// * `0x67..=0x6A`
    /// * `0x6C`
    /// * `0x72..=0x75`
    /// * `0xE8`
    /// * `0xF8..=0xFF`
    ///
    /// なお、正規パスワードの場合は 6-bit に収まる。
    pub key: Key,
}

impl GameState {
    /// ゼロクリアされたゲーム状態を返す。
    ///
    /// 結果をそのままパスワード化すると、デバッグモードを起動する裏技パスワードとなる。
    pub const fn zero() -> Self {
        const {
            Self {
                fortune_number: FortuneNumber::zero(),
                score: Score::zero(),
                total_win_count: 0,
                stage_win_count: StageWinCount::zero(),
                gameover_count: GameoverCount::zero(),
                stage: Stage::zero(),
                hand_ball_count: HandBallCount::zero(),
                life: Life::zero(),
                key: Key::zero(),
            }
        }
    }
}

/// 運命数 (6-bit)。
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct FortuneNumber(u8);

impl_bounded_uint!(FortuneNumber, u8, 0x3F);

/// 得点 (24-bit)。
pub type Score = PackedBcd6;

/// 現在の面における打ち止め回数 (6-bit)。
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct StageWinCount(u8);

impl_bounded_uint!(StageWinCount, u8, 0x3F);

/// ゲームオーバー回数 (7-bit)。
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct GameoverCount(u8);

impl_bounded_uint!(GameoverCount, u8, 0x7F);

/// 現在の面 (3-bit)。
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct Stage(u8);

impl_bounded_uint!(Stage, u8, 7);

/// 持ち玉 (24-bit)。
pub type HandBallCount = PackedBcd6;

/// 残機 (3-bit, プレイ中の自機を含まない)。
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct Life(u8);

impl_bounded_uint!(Life, u8, 7);

/// 暗号鍵 (8-bit, 値に制限あり)。
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct Key(u8);

impl Key {
    /// 値 0 を返す。
    pub const fn zero() -> Self {
        Self(0)
    }

    /// 内部値から値を作る。
    pub const fn new(inner: u8) -> Option<Self> {
        if Self::_inner_is_valid(inner) {
            Some(unsafe { Self::new_unchecked(inner) })
        } else {
            None
        }
    }

    /// 内部値から値を作る。
    ///
    /// # Safety
    ///
    /// `inner` は有効値でなければならない。
    pub const unsafe fn new_unchecked(inner: u8) -> Self {
        unsafe { std::hint::assert_unchecked(Self::_inner_is_valid(inner)) }

        Self(inner)
    }

    const fn _inner_is_valid(inner: u8) -> bool {
        PasswordChar::encode_8bit(inner).is_some()
    }

    /// 内部値を返す。
    pub const fn get(self) -> u8 {
        self.0
    }

    /// 全ての暗号鍵を昇順で返す。
    pub fn iter(
    ) -> impl DoubleEndedIterator<Item = Self> + ExactSizeIterator + std::iter::FusedIterator + Clone
    {
        #[rustfmt::skip]
        const XS: [u8; 82] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
            0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
            0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F,
                                                      0x67, 0x68, 0x69, 0x6A,       0x6C,
                        0x72, 0x73, 0x74, 0x75,
                                                            0xE8,
                                                            0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD, 0xFE, 0xFF,
        ];

        XS.into_iter().map(|x| unsafe { Self::new_unchecked(x) })
    }
}

impl TryFrom<u8> for Key {
    type Error = KeyError;

    fn try_from(inner: u8) -> Result<Self, Self::Error> {
        Self::new(inner).ok_or(KeyError(inner))
    }
}

impl From<Key> for u8 {
    fn from(key: Key) -> Self {
        key.get()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyError(u8);

impl std::fmt::Display for KeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid key: {:#04X}", self.0)
    }
}

impl std::error::Error for KeyError {}

/// 6 桁 packed BCD (リトルエンディアン)。
///
/// ただし、実際には各バイトの値に関する制限はない。
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Deserialize, Serialize)]
#[serde(transparent)]
pub struct PackedBcd6 {
    array: [u8; 3],
}

impl PackedBcd6 {
    pub const fn zero() -> Self {
        Self { array: [0; 3] }
    }

    pub const fn new(array: [u8; 3]) -> Self {
        Self { array }
    }

    pub const fn as_array(self) -> [u8; 3] {
        self.array
    }

    /// 正しい packed BCD かどうかを返す。
    pub const fn is_valid(self) -> bool {
        Self::byte_is_valid(self.array[0])
            && Self::byte_is_valid(self.array[1])
            && Self::byte_is_valid(self.array[2])
    }

    const fn byte_is_valid(b: u8) -> bool {
        let tens = b >> 4;
        let ones = b & 0x0F;

        tens <= 9 && ones <= 9
    }
}

impl std::ops::Index<usize> for PackedBcd6 {
    type Output = u8;

    fn index(&self, idx: usize) -> &Self::Output {
        &self.array[idx]
    }
}

impl std::ops::IndexMut<usize> for PackedBcd6 {
    fn index_mut(&mut self, idx: usize) -> &mut Self::Output {
        &mut self.array[idx]
    }
}
