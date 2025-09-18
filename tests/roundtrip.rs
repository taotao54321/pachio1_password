use pachio1_password::*;

#[test]
fn roundtrip() {
    let state = GameState {
        fortune_number: FortuneNumber::new(3).unwrap(),
        score: PackedBcd6::new([0x42, 0x01, 0x10]),
        total_win_count: 36,
        stage_win_count: StageWinCount::new(7).unwrap(),
        gameover_count: GameoverCount::new(0).unwrap(),
        stage: Stage::new(7).unwrap(),
        hand_ball_count: PackedBcd6::new([0x18, 0x49, 0x02]),
        life: Life::new(5).unwrap(),
        key: Key::new(0x3F).unwrap(),
    };
    let password: Password = "りべげござけめぐらじいつごぐだぽ".parse().unwrap();

    assert_eq!(save_to_password(&state), password);
    assert_eq!(load_from_password(&password).unwrap(), state);
}
