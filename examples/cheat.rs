//! デバッグメニューを起動する裏技パスワードを列挙する。
//! 正規でないパスワード文字も含む。
//!
//! なお、開発者が意図したものは "かまとと ぶりつこ みいはあ ぷろぐれ" だと思われる。

use pachio1_password::*;

fn main() -> anyhow::Result<()> {
    let mut state = GameState::zero();

    for key in 0..=0x3F {
        state.key = Key::new(key).unwrap();
        let password = save_to_password(&state);

        println!("[key={key:#04X}, password=\"{password}\"]");

        for pw in password.equivalents() {
            println!("{pw}");
        }

        println!();
    }

    Ok(())
}
