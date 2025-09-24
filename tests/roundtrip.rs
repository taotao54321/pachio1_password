use pachio1_password::*;

#[test]
fn roundtrip() {
    let cases = &[
        (
            "ぶきあさぞぱところじごげめはぷま",
            GameState {
                fortune_number: FortuneNumber::new(3).unwrap(),
                score: PackedBcd6::new([0x42, 0x01, 0x10]),
                total_win_count: 36,
                stage_win_count: StageWinCount::new(2).unwrap(),
                gameover_count: GameoverCount::new(0).unwrap(),
                stage: Stage::new(7).unwrap(),
                hand_ball_count: PackedBcd6::new([0x60, 0x62, 0x00]),
                life: Life::new(5).unwrap(),
                key: Key::new(0x1B).unwrap(),
            },
        ),
        (
            "ぼえうすずべつたへごなくでせぱ７",
            GameState {
                fortune_number: FortuneNumber::new(3).unwrap(),
                score: PackedBcd6::new([0x42, 0x01, 0x10]),
                total_win_count: 36,
                stage_win_count: StageWinCount::new(2).unwrap(),
                gameover_count: GameoverCount::new(0).unwrap(),
                stage: Stage::new(7).unwrap(),
                hand_ball_count: PackedBcd6::new([0x60, 0x62, 0x00]),
                life: Life::new(5).unwrap(),
                key: Key::new(0xFF).unwrap(),
            },
        ),
    ];

    for (password, state) in cases {
        let password: Password = password.parse().unwrap();
        assert_eq!(save_to_password(&state), password);
        assert_eq!(load_from_password(&password).unwrap(), *state);
    }
}
