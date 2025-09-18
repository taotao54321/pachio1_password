use bitvec::{array::BitArray, field::BitField as _, order::Msb0};

use crate::game::{
    FortuneNumber, GameState, GameoverCount, HandBallCount, Key, Life, PackedBcd6, Score, Stage,
    StageWinCount,
};
use crate::load::LoadError;
use crate::password::{Password, PasswordChar};

type Bits = BitArray<[u8; 16], Msb0>;

/// 8-bit 形式セーブデータ。
pub(crate) struct Savedata8 {
    bytes: [u8; 16],
}

impl Savedata8 {
    pub fn bytes(&self) -> [u8; 16] {
        self.bytes
    }

    pub fn from_game_state(state: &GameState) -> Self {
        let mut bits = Bits::new([0; 16]);
        state.fortune_number.store_to_bits(&mut bits, 8);
        state.score.store_to_bits(&mut bits, 14);
        state.total_win_count.store_to_bits(&mut bits, 38);
        state.stage_win_count.store_to_bits(&mut bits, 46);
        state.gameover_count.store_to_bits(&mut bits, 52);
        state.stage.store_to_bits(&mut bits, 59);
        state.hand_ball_count.store_to_bits(&mut bits, 62);
        state.life.store_to_bits(&mut bits, 86);

        let mut bytes = bits.into_inner();
        bytes[15] = state.key.get();

        let check = Self::calc_check(bytes);
        bytes[0] = u8::try_from(check & 0xFF).unwrap();
        bytes[11] |= u8::try_from(check >> 2).unwrap();

        Self::scramble(&mut bytes);

        Self { bytes }
    }

    pub fn to_game_state(&self) -> Result<GameState, LoadError> {
        let mut bytes = self.bytes;

        Self::descramble(&mut bytes);

        let check_hold = u16::from(bytes[0]) | (u16::from(bytes[11] & (1 << 6)) << 2);
        bytes[0] = 0;
        bytes[11] &= !(1 << 6);

        let check_calc = Self::calc_check(bytes);
        if check_calc != check_hold {
            return Err(LoadError {
                check_calc,
                check_hold,
            });
        }

        let key = Key::new(bytes[15]).unwrap();

        let bits = Bits::new(bytes);
        let fortune_number = FortuneNumber::load_from_bits(&bits, 8);
        let score = Score::load_from_bits(&bits, 14);
        let total_win_count = u8::load_from_bits(&bits, 38);
        let stage_win_count = StageWinCount::load_from_bits(&bits, 46);
        let gameover_count = GameoverCount::load_from_bits(&bits, 52);
        let stage = Stage::load_from_bits(&bits, 59);
        let hand_ball_count = HandBallCount::load_from_bits(&bits, 62);
        let life = Life::load_from_bits(&bits, 86);

        Ok(GameState {
            fortune_number,
            score,
            total_win_count,
            stage_win_count,
            gameover_count,
            stage,
            hand_ball_count,
            life,
            key,
        })
    }

    fn calc_check(bytes: [u8; 16]) -> u16 {
        let key = bytes[15];

        let mut check: u16 = 0;

        for b in bytes.into_iter().rev() {
            check = check.wrapping_add(u16::from(key));
            check ^= u16::from(b);
            check <<= 1;
            if check & (1 << 8) == 0 {
                check ^= 0x79
            }
        }

        check & 0x1FF
    }

    fn scramble(bytes: &mut [u8; 16]) {
        let check_lo = bytes[0];

        for b in bytes[1..=10].iter_mut() {
            *b = b.wrapping_add(check_lo);
        }
    }

    fn descramble(bytes: &mut [u8; 16]) {
        let check_lo = bytes[0];

        for b in bytes[1..=10].iter_mut() {
            *b = b.wrapping_sub(check_lo);
        }
    }
}

impl std::fmt::Debug for Savedata8 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        DebugBytes(self.bytes).fmt(f)
    }
}

/// 6-bit 形式セーブデータ。
///
/// 各バイトは 6-bit 値で、上位 2-bit は 0。
pub(crate) struct Savedata6 {
    bytes: [u8; 16],
}

impl Savedata6 {
    #[allow(dead_code)]
    pub fn bytes(&self) -> [u8; 16] {
        self.bytes
    }

    pub fn from_password(password: &Password) -> Self {
        let bytes = password.chars().map(Self::char_to_byte);

        Self { bytes }
    }

    pub fn to_password(&self) -> Password {
        let chars = self.bytes.map(Self::byte_to_char);

        Password::new(chars)
    }

    fn byte_to_char(b: u8) -> PasswordChar {
        let ch = match b {
            0x00..=0x03 => b + 0xB1,
            0x04..=0x14 => b - 0x04 + 0xB6,
            0x15..=0x28 => b - 0x15 + 0xC9,
            0x29..=0x33 => b - 0x29 + 0x61,
            0x34..=0x3F => b - 0x34 + 0x6E,
            _ => unreachable!(),
        };

        PasswordChar::try_from(ch).unwrap()
    }

    fn char_to_byte(ch: PasswordChar) -> u8 {
        let ch = ch.to_u8();

        let b = match ch {
            0x00..=0x6D => ch.wrapping_sub(0x38),
            0x6E..=0xB0 => ch.wrapping_sub(0x3A),
            0xB1..=0xB5 => ch.wrapping_sub(0xB1),
            0xB6..=0xC8 => ch.wrapping_sub(0xB2),
            0xC9.. => ch.wrapping_sub(0xB4),
        };
        b & 0x3F
    }

    pub fn from_savedata8(save8: &Savedata8) -> Self {
        fn hi2(b: u8) -> u8 {
            b >> 6
        }
        fn pack_hi2s(bytes: [u8; 16], i: usize) -> u8 {
            hi2(bytes[i]) | (hi2(bytes[i + 1]) << 2) | (hi2(bytes[i + 2]) << 4)
        }

        let mut bytes = save8.bytes();

        // bytes[11] を上書きするので、逆順に処理せねばならないことに注意。
        bytes[14] = pack_hi2s(bytes, 9);
        bytes[13] = pack_hi2s(bytes, 6);
        bytes[12] = pack_hi2s(bytes, 3);
        bytes[11] = pack_hi2s(bytes, 0);

        Self::scramble(&mut bytes);

        Self { bytes }
    }

    pub fn to_savedata8(&self) -> Savedata8 {
        fn unpack_hi2s(bytes: &mut [u8; 16], i: usize, j: usize) {
            let b = bytes[j];
            bytes[i] |= (b & 0b11) << 6;
            bytes[i + 1] |= ((b >> 2) & 0b11) << 6;
            bytes[i + 2] |= ((b >> 4) & 0b11) << 6;
        }

        let mut bytes = self.bytes;

        Self::scramble(&mut bytes);

        unpack_hi2s(&mut bytes, 0, 11);
        unpack_hi2s(&mut bytes, 3, 12);
        unpack_hi2s(&mut bytes, 6, 13);
        unpack_hi2s(&mut bytes, 9, 14);

        for b in bytes[11..=14].iter_mut() {
            *b &= !0x3F;
        }

        Savedata8 { bytes }
    }

    /// de-scramble でもある。
    ///
    /// これを行った後、bytes 内の各バイトは 6-bit 値 (上位 2-bit は 0) となる。
    fn scramble(bytes: &mut [u8; 16]) {
        #[rustfmt::skip]
        const TABLE: [[u8; 15]; 4] = [
            [
                0x16, 0x03, 0x1A, 0x17, 0x09, 0x12, 0x1A, 0x17,
                0x10, 0x03, 0x1A, 0x04, 0x1A, 0x01, 0x09,
            ],
            [
                0x32, 0x1B, 0x2D, 0x12, 0x32, 0x1B, 0x2D, 0x12,
                0x31, 0x1B, 0x2D, 0x22, 0x00, 0x2B, 0x2D,
            ],
            [
                0x0D, 0x12, 0x1B, 0x1B, 0x31, 0x2D, 0x19, 0x01,
                0x15, 0x08, 0x1F, 0x15, 0x28, 0x32, 0x2E,
            ],
            [
                0x07, 0x09, 0x07, 0x0A, 0x0D, 0x34, 0x0D, 0x14,
                0x27, 0x28, 0x2C, 0x2F, 0x3E, 0x36, 0x1F,
            ],
        ];

        let xor_array = &TABLE[usize::from(bytes[15] & 3)];

        for (b, &xor) in bytes[..15].iter_mut().zip(xor_array) {
            *b = (*b ^ xor) & 0x3F;
        }
    }
}

impl std::fmt::Debug for Savedata6 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        DebugBytes(self.bytes).fmt(f)
    }
}

trait BitFieldExt {
    fn load_from_bits(bits: &Bits, idx: usize) -> Self;
    fn store_to_bits(&self, bits: &mut Bits, idx: usize);
}

impl BitFieldExt for u8 {
    fn load_from_bits(bits: &Bits, idx: usize) -> Self {
        bits[idx..][..8].load_be()
    }
    fn store_to_bits(&self, bits: &mut Bits, idx: usize) {
        bits[idx..][..8].store_be(*self);
    }
}

impl BitFieldExt for PackedBcd6 {
    fn load_from_bits(bits: &Bits, idx: usize) -> Self {
        Self::new(std::array::from_fn(|i| bits[idx + 8 * i..][..8].load_be()))
    }
    fn store_to_bits(&self, bits: &mut Bits, idx: usize) {
        for i in 0..3 {
            bits[idx + 8 * i..][..8].store_be(self[i]);
        }
    }
}

impl BitFieldExt for FortuneNumber {
    fn load_from_bits(bits: &Bits, idx: usize) -> Self {
        Self::new(bits[idx..][..6].load_be()).unwrap()
    }
    fn store_to_bits(&self, bits: &mut Bits, idx: usize) {
        bits[idx..][..6].store_be(self.get());
    }
}

impl BitFieldExt for StageWinCount {
    fn load_from_bits(bits: &Bits, idx: usize) -> Self {
        Self::new(bits[idx..][..6].load_be()).unwrap()
    }
    fn store_to_bits(&self, bits: &mut Bits, idx: usize) {
        bits[idx..][..6].store_be(self.get());
    }
}

impl BitFieldExt for GameoverCount {
    fn load_from_bits(bits: &Bits, idx: usize) -> Self {
        Self::new(bits[idx..][..7].load_be()).unwrap()
    }
    fn store_to_bits(&self, bits: &mut Bits, idx: usize) {
        bits[idx..][..7].store_be(self.get());
    }
}

impl BitFieldExt for Stage {
    fn load_from_bits(bits: &Bits, idx: usize) -> Self {
        Self::new(bits[idx..][..3].load_be()).unwrap()
    }
    fn store_to_bits(&self, bits: &mut Bits, idx: usize) {
        bits[idx..][..3].store_be(self.get());
    }
}

impl BitFieldExt for Life {
    fn load_from_bits(bits: &Bits, idx: usize) -> Self {
        Self::new(bits[idx..][..3].load_be()).unwrap()
    }
    fn store_to_bits(&self, bits: &mut Bits, idx: usize) {
        bits[idx..][..3].store_be(self.get());
    }
}

struct DebugBytes([u8; 16]);

impl std::fmt::Debug for DebugBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[")?;

        for (i, b) in self.0.into_iter().enumerate() {
            if i != 0 {
                f.write_str(", ")?;
            }
            write!(f, "{b:#04X}")?;
        }

        f.write_str("]")?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_codec() {
        // * バイト 0..=0x3F とそれをエンコードした文字は一対一対応している。
        // * 全てのエンコード結果は正規のパスワード文字である。

        let mut chs: Vec<_> = (0..=0x3F).map(Savedata6::byte_to_char).collect();
        chs.sort_unstable();
        chs.dedup();

        assert_eq!(chs.len(), 0x40);
        assert!(chs.iter().copied().all(PasswordChar::is_normalized));
    }

    #[test]
    fn test_decode() {
        // * 全てのパスワード文字をデコードしたとき、バイト 0..=0x3F の全てが現れる。
        // * 等価な文字同士ではデコード結果が等しい。

        let mut bs: Vec<_> = PasswordChar::iter().map(Savedata6::char_to_byte).collect();
        bs.sort_unstable();
        bs.dedup();

        assert_eq!(bs.len(), 0x40);

        for ch in PasswordChar::iter() {
            let b = Savedata6::char_to_byte(ch);
            assert!(ch
                .equivalents()
                .iter()
                .all(|&equiv| Savedata6::char_to_byte(equiv) == b));
        }
    }

    #[test]
    fn test_codec_roundtrip() {
        for b in 0..=0x3F {
            let ch = Savedata6::byte_to_char(b);
            assert_eq!(Savedata6::char_to_byte(ch), b);
        }
    }
}
