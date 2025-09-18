use serde::{Deserialize, Serialize};

use crate::bounded::impl_bounded_uint;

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

    /// 暗号鍵 (6-bit)。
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

/// 暗号鍵 (6-bit)。
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct Key(u8);

impl_bounded_uint!(Key, u8, 0x3F);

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
