//! デバッグメニューを起動する裏技パスワードを列挙する。
//! 正規でないパスワード文字も含む。
//!
//! なお、開発者が意図したものは "かまとと ぶりつこ みいはあ ぷろぐれ" だと思われる。

use pachio1_password::*;

fn main() -> anyhow::Result<()> {
    let mut state = GameState::zero();
    let mut count = 0;

    for key in Key::iter() {
        state.key = key;
        let password = save_to_password(&state);

        println!("[key={:#04X}, password=\"{password}\"]", key.get());

        for pw in password.equivalents() {
            println!("{pw}");
            count += 1;
        }

        println!();
    }

    eprintln!("count: {count}");

    Ok(())
}
