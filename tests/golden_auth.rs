use std::{net::SocketAddr, path::Path, sync::Arc};

use reqwest::StatusCode;
use silo::server::{
    AppState,
    config::{AuthConfig, Config, DatabaseConfig, S3AuthConfig, StorageConfig, TokenAuthConfig},
    crypto::generate_kek_b64,
    db::tokens,
    serve::build_unified_router,
};
use tokio::net::TcpListener;

const GOLDEN_HS512_KEY_HEX: &str = "11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3ca";
const GOLDEN_MLDSA65_PK_B64: &str = "VT4FMHm_ozN5FdOdWIGRilravX0LHtLK0MjuL4QSxoPJVdtT-KB7ojMA-o7dDOz9HwXS9Ps2T_sU6jljeyHvTC2PEni23L27lLhKZzZOFmqKDeKMPlW5ysu_m2Kwn3Af7j81fgYPEPg6ZKOi-UnEJJdKcffQzlLl7qWYzY4aWICzEVdegaqoAP10fNTzQwE4n3Q31ETUlijM2g0SRL6m5GWjJoa2-9twVIfSGx7RS4tsdVL8yiLj_nTi3vvWE-vfW2ahk4diDdrQJOos-v392JCzCLRet9rehkLhPvGE2VN3qdfo4f_5-4OMZv5Xoc1iIj80T3L16WQM2omkfoar4wdFMsuGvGjoVFV2Eenm-RjC8Tt9Hb4-lTY6jKg5Goqc6iSd-TtgiZvYzn8waBmZJoXsTwAB-r22CiWVPfJ3xbeTODoEMl5qtzh36r0i762xgKwHB054hFyS0ZDQKjBXJXPKhu4Vpyg_uAu2WIxjdYSxRdfT4y4lAGn9FqWzZVIGgBxL-ymj1R-9rOYLHwbhyIXlk5-5in83nmscO7Hie9JYgxdQEH9Itx1npGX_Z5wRkkpkWKmMrIuLla5ckiMkE4c43GdA3y2LweKOmsW7uUA76KoqxQgGGE72hXIaVP3Ew_J5I3qAXx1LlrI_HS0mH7GMvzZmNoefaxEkgWgIbVU38Orw0CsQ9S9KT22PkndvVRU13wu-s5ZGzPHihHXFXxfruhjvmux3OdSzmWbje3zN2I7v-ibeIgaPfVuBwEs_Eskgf9aAObP9hHk46EzrN0liv5g7qogTGSU04Bv2oDT9OZ1nY85C7bSarZZqOqqA6tgDU75-SEyya7ftqjqfHrK9zVM8tgPgBHUl7r1x3dmvnF7zB_QVgnS6FyrwGv4VK65hEA6vTrO0qOkq-M0qr2KAuCf8uO1wxUEfchf8BkDOow9WTluJJYwd7vqnaN9DLLmlVjrA1nYMSqn1nX9K4eh7CYdjeeCa548nVwX2phLwd93mN2c8l_CH2-_iYZoLLB-DUaRwzLCSsc4pDTUFBG6viVG9h69ykvZrai_LL9XXhw2aMh4uJFkHDHm0D-Vb9FZNNaAjB5CpCi4GyBAk5iMfsn0rNh4L_VLRAr60hkesQK77rqVHzr1l442PrYJEZ5rMDOHS5wPu7jargE9qu27fyCoewEhcd2WzSE5N4fROOsA5cvWYcZHVenGb3Zcaiszf5YECDZUkWnP3Fuf-DWvCPd2RyLXBgjsFSkD8aX46QKQygdGuvNSHufze-ZWaVISUhbb_a9QsSw2aBiM9UGkez069UOYEHMb2QReQ35JSAClh7perjLKnCjs-czXTTApmciFIpmwVO83yXNckwQPGnze-4k1jNy__f3SYpy4Nuk5EGXKLl_Aj19AfU0Ms3dmFhcl32xsB3Gq8EjBOMWDJ5ipbPjvsVr851qerpIIrSt-9pHMcRtW-MhX2xcEd7GCb5zsclgobwFguWqxZ0kpl7x-pmQL74pNgmfgqv3PLMxbT2SI6LaHiFDd4dlLpCiLLUKmuPonI5xckHp_EqFAwxts0p2Y209PRAeTVLhabrSn9N41VEY8UbjH0NikR2EyyqopGys16tH7Odq6Yq1Pc-cbe4139WACZvJGDtjVVwkace_T85OzUqIs59L7kgjPolw-RCwNCMGzrQDX6GS9vCPrvV3RgqT27GlClFzgNDmSDNH1ITUTghKtX4ySJlpFXWEz5ZW7gIV5NfrP9VHAr81ksXal9jiJ4TJo9rW6f7SK6wSi11n2x3qONlneASIxrn0cbLhMvCxDw5YJRLJkEn9DMc7lq4aqZCjE-BvX22YNCFPUvv2HoS8VGxvOPdp-RWEfkWTdTyr1ZsCI7ImOTtsSRT5DF71_VSEnbuE-0YclUo31FN2AASXriTFW3WYtD-ccHpfJ-R3rYouklkhNjZYWzJ0CK9zaWJ6wCH5riANaXuc6kuxv_WO8YtcbVtlQ3ZfY-PZ7aXLrEv43r_uP3nUx_nyV9rFH-Y0BST42zZ6zqxMB44M60VjPGzObjWa0jSPYGI3fUyWgHOrkXI8lA3SgIChwDETOLJMU9GDv7Qd-Odu-51xPXAB18f8puBsDuoUmvq-U127neCQ-qXhN_R9ZMGPNpeDeWZ7Y8OJz4aYDSF23vg3b9I8zO42jJ0TAqyfQQGEkDWGHhd9AP-4P6gkzvcI4kRW1h2_s2V8llkPmiyN09tIt9FxkpI_ioEWf12pyHOC6EiOs8OrfRIwREdLo8KRNOpgHOBivMTwIsOwBDfcCMJylKhcJHMZlugl3Unmm8G56mKE_wAB-niEbNCrFKcdDVnegj-pVJM_sKk1v7pT9ZYcWxR8zmegPYjSKJWhWEqCsqKdwacdAVA_D7eIs0xXVyzvhuKDjpNTdpy6gCfqY8II7f_fYwMs4Sftsk_wXy8JFpwZqnb88fo6JJe_gdKFWMJec9JaGk3DGA5NWAUI3iqNLoSuCbg5tSizfFtSfoB7dkGDfrQgyX_4F2wpH9jqf1hFBLZqu5583zDTd2nmjxChlW1h6U6Ms-gyG2-w245gfn5BietBqS3Wl1aSWewdRyLS5wmfwzlQQ";
const GOLDEN_HS512_TOKEN: &str = "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzUxMiJ9.eyJzdWIiOiJhbGljZSIsImlzcyI6Imh0dHBzOi8vYXV0aC5zZXJ2d29ya3MuZGV2LyIsImF1ZCI6WyJiYW5rIiwiY2FzdCIsInZlY28iLCJ3YXJwIl0sImlhdCI6MTc2MzMwODgwMCwibmJmIjoxNzYzMzA4ODAwLCJleHAiOjQxMDI0NDQ4MDAsImp0aSI6IjAxOTVmM2E0LTAwMDAtNzAwMC04MDAwLTAwMDAwMDAwMDAwMSIsImh0dHBzOi8vand0LnNlcnZ3b3Jrcy5kZXYvdjEiOnsiYWRtaW4iOmZhbHNlLCJiYW5rIjp7ImNhY2hlcyI6eyJwcm9kKiI6eyJyZWFkIjp0cnVlLCJ3cml0ZSI6dHJ1ZSwiYWRtaW4iOmZhbHNlfX19LCJjYXN0Ijp7InJlcG9zIjp7InNlcnZ3b3Jrcy8qIjp7InJlYWQiOnRydWUsInRyaWdnZXIiOnRydWUsImNvbnRyb2wiOnRydWUsInJlZ2lzdGVyIjpmYWxzZSwiYWRtaW4iOmZhbHNlfX19LCJ2ZWNvIjp7InNjb3BlcyI6WyJyZXBvOnJlYWQiLCJyZXBvOndyaXRlIl0sInJlcG9zIjp7InNlcnZ3b3Jrcy8qIjp7InJlYWQiOnRydWUsIndyaXRlIjp0cnVlLCJhZG1pbiI6ZmFsc2V9fX0sIndhcnAiOnsib3JncyI6eyJzZXJ2d29ya3MiOnsicmVhZCI6dHJ1ZSwid3JpdGUiOnRydWUsImFkbWluIjpmYWxzZX19LCJuZXR3b3JrcyI6eyJwcm9kIjp7InJlYWQiOnRydWUsIndyaXRlIjpmYWxzZSwiYWRtaW4iOmZhbHNlfX19fX0.SjFpMswd52lQbmr9_--UDbbP7nsLuCBqaiW6waRDSLHKw5dtFQbekvYBcmcwo36_zJNi1geyRxMipjIi9Uwqkg";
const GOLDEN_MLDSA65_TOKEN: &str = "eyJ0eXAiOiJKV1QiLCJhbGciOiJNTC1EU0EtNjUifQ.eyJzdWIiOiJhbGljZSIsImlzcyI6Imh0dHBzOi8vYXV0aC5zZXJ2d29ya3MuZGV2LyIsImF1ZCI6WyJiYW5rIiwiY2FzdCIsInZlY28iLCJ3YXJwIl0sImlhdCI6MTc2MzMwODgwMCwibmJmIjoxNzYzMzA4ODAwLCJleHAiOjQxMDI0NDQ4MDAsImp0aSI6IjAxOTVmM2E0LTAwMDAtNzAwMC04MDAwLTAwMDAwMDAwMDAwMSIsImh0dHBzOi8vand0LnNlcnZ3b3Jrcy5kZXYvdjEiOnsiYWRtaW4iOmZhbHNlLCJiYW5rIjp7ImNhY2hlcyI6eyJwcm9kKiI6eyJyZWFkIjp0cnVlLCJ3cml0ZSI6dHJ1ZSwiYWRtaW4iOmZhbHNlfX19LCJjYXN0Ijp7InJlcG9zIjp7InNlcnZ3b3Jrcy8qIjp7InJlYWQiOnRydWUsInRyaWdnZXIiOnRydWUsImNvbnRyb2wiOnRydWUsInJlZ2lzdGVyIjpmYWxzZSwiYWRtaW4iOmZhbHNlfX19LCJ2ZWNvIjp7InNjb3BlcyI6WyJyZXBvOnJlYWQiLCJyZXBvOndyaXRlIl0sInJlcG9zIjp7InNlcnZ3b3Jrcy8qIjp7InJlYWQiOnRydWUsIndyaXRlIjp0cnVlLCJhZG1pbiI6ZmFsc2V9fX0sIndhcnAiOnsib3JncyI6eyJzZXJ2d29ya3MiOnsicmVhZCI6dHJ1ZSwid3JpdGUiOnRydWUsImFkbWluIjpmYWxzZX19LCJuZXR3b3JrcyI6eyJwcm9kIjp7InJlYWQiOnRydWUsIndyaXRlIjpmYWxzZSwiYWRtaW4iOmZhbHNlfX19fX0.W-WXo_1MtquPiqlqlZf6zQgE8F1YGWvUnZriI6H7j4arMJ_8vpU4BXsQVy5qaA28WJiElGJVBy-cpVsNBcwoMsS1g4T2ZekXdVcuRmlRxRIFP39QpLqiR6ZD4Bq5Ud4obQM7A5knsqAO-psfSq3r5jLuIBncSQ9PO9X6zEw4BaF89WV8PBO2AArpMGIBX99RZKKhHC3MSdnl4iqB8RAd3R8lY1pIA_-qKxET3Z8Hk-K4g39aRkxpyInBBlGCXG3E0iuT0q9Jkt3y1T2c7xTCX0pzGUXlkfOjYk8QB4AWky0ULCGSDhhUY5eEidqYQ6UhCxc8MnjacU0Bq6XsPh8DHgv3lTdG4b2a9_SkyIptDihvf2GLz_PKwFccn3cG4iQpk9LDFFBmXk5Q-JUdjr_oCJ0ct7KiumA8KTCERJEIsg0B5S5ITFqxFNrHxnRhIE9GmeBWtid3jznbVDmxhMjt2gxiEeat7ct_5UqIjZwnVI8Zh4WmcnfY15I3frb7KBy2lUbKyZoV0JGZJfEd0OvhtUjVZGL3BywiYItF65Pf_bIQvnLm8-Crclmwby8y3-rBdr-bdaS6SN_oYlupnYJFzNKUSdEmUiK3wG0Nt5f5xw9an5pYBKATR23V4UdI7Z47uWHWtiQJgjrBtAQct53TFkvprQ4YSo3nY3tisF7iugq3vbMGkgBdmJ1W6jeXKoW0QbQzp_ctvqfNn3-UBhD6W5o6_6OiYc3btt7xpc07Z24rwfR3ZtDAThi6kFOcD2SMt7N6rn5hkFBnMKHaW2vYUMZSp2Ydc2vUn1POtAJqht5bsD9Xpp0KSwU7alE_bCOc1G7DViVSEu3rfie1ujtOxQgPXCYeI4YIxQaWKLPJrZFpV66I3YapUstZ7ayEjB-36esmcuP2pYcRYgCMnk0ZiZzsG2P3ycBMZoq7e3PXo8aIi3m57vLdmUAmEODB0BwHLvCvck3XAfZ6h9jMmMvlboUnrlxovIARYP13_1SDK-trTfAULsCMCYzSp2nCf-e5_qMvW6f9SActmwctXOC31qlpiCyRLxrrp4w3_vZX1u8ui7S2pEsL1-8tnINtM1caWgfElbZX_Tf-uaBzsS7P8-gxZxE7xgm0GPcMBqF-NGcTKZc9V8_ivKfo9RaBTD0WoLf5JRW0g009D-BO9xYgWrLCDJjXVHLHyGRE9J555NcN6x79g_TPZd0yMVonj1LNtlvjtCXTSIxOUUERWKHBUNXyz4TXbnTtBnZp_zdXi8sSA5rkp5KCy7Hlgc3nTF5oMtVEQcRQcq3baKLgpEOUvPEjwvu94BTZEKqc7tKR-Z_QWTmk0EPhXb0cNhtS5hF4F5MVyG9GyVz2sr8gMzdUqfoG--XGMRoU65komTRs59F85EqPHc3BhleP9CCsswezSOHZ-MMs4XdTmKNIc7pGDe09UbN92lMSlDwkn-sV8Fa8MA2L-OaLlZBZMQxOtO_pxXQQ6_sawpIZ98EQNBPDqo1EP0-RtcvvxOrydj0KHmFLdBu6i3KQXvCN1K_mV5TQsDbzNi_2B_eFU_GOONZ1hZQphpA9RCVSZZxEJvJ4VfWw1l_7N2eAq_AMHTGRLEd9D-HtR--tJeTVaiRFRTJQ-t-RVFMbkEwXZSV5I-hejaBPFuiaqqNhnDneo-JSuSkPYoYLLAmAgr8A2itc3SMztAi2DV3AkloNgTC8o4_J_U-7MB7HRtjyWxSiW8RKgb2k7oaam0YK11Euh-ywz0nPE82aDqAgdwUOpjoBHk7LPFrn4C4qExRnJvvRn89bdhWE_958AaYSL9s9eReDpMX6GDkygSW0YyiKpSPAdi36Vnc-arTCTXlb-s2op3eSgNiotSeQxmE5CYle8Hc8uRJ1UkIbpgmjPnHh-8XMVHN1gMRhZbKcJHeDI5g3V4XLAWDb_nLng8tEHIccT-6d5tgletjUVb2XKgqWIvB-Di6YRo8Sp6ozITTPjfrflCOisx8z8JdaJJ9fxgZX-CSBvAK0EEU62fX4a9pwcypJfRxOMLc2QfN6MwO7MDnL1JAV4y_7hsgN4m4zbDvycX2LGNiO6r5Qj1xwqoosUsAfiSXHlW4nbaRwrYeewicNoO5i8LPAtesLf6IVYF0uvS3R1jI6KapnZvUOdJnU37b2-gzyMu8uxRREdsMtPltLzZR-CLJL2KO0JyCxHlP_3l8ifnpqaEfbUbvCTHfTpjkCxLg2OMmMggq5VODJJlCD_9g0Uv7QFTYKKWQ8ZvWIuCv_t9AdvrUp6-UUO6R-270pViZnqQgFVS7ELi8YoEPG9q3CympwZ-nhWZ3_c4Q7cQcirP5wMSp1YvBmhOgZTppQ1K73lXLKMwvCoKP1V0gMa3x62oKmG0-MhS9kSUtIT3CeAK07OSOGB3Pz-cGZD_w-3dleOAgRPPmoq60Rr2c58YoOW-hZL4Nj6eWgJwIU9l1bUUt8Q1-1Yw-92b7_Ua8qPCPzPUtkoLX6QsD5aOi9euzvHYZOGYA7BwxxNGO-hhADD0EcaApeqsp8tgaoVk2eCRIO0KeeU7l4WsH1ASgNRveweAlqyCTCnN05y-0CLXCOQ_ZAqtnWajO_1sYZ-MFibWk2vUeNoXNr08NWYsIL9-WraX_MOu5rCcZVx_ebZTGJGB-IYkuPVBKB2g4Q1XqRkZD-3BPxYE-C8Gt43GUbpACqAAvp6yxkpoQRNuHr49wxnSWd4AYM0DGuOR8LekXsr6W3NZ8MuMcY4RGHASOlZDbD13IV29paZTd5Ovs4gEuM4yhwuC-Amxz-jx9LHUvyffAWzsmwlWl6-lK2ogCyfO7zxqFa2Xdsvw85pJOAmT-maUwp8RSeXMGXP9LBjMY-x9uYHKG5zfEWaILT-4a2j2DjqSV5vOsOJdymwpp355_CwnN5L7DUxXbZ0i0UmadLuGZrF78WJ0Ig1IeHuV3s9exStiZoEcwh2At_pRTCHQTd3_wxrsLzbCJkg0ZvNWPKmWRS4pkHdl8DNJFqV-crKYFbhfn3nTjsnd63GRvNl54zjPl0PhRgW-VlyQGlZSL3aTsUDrkhxnfmOkNXijlfNWNrEDoITdMff67QCZJB2_0O6wuyCFtjmmx8qTnBLouSCywi-1XV9wYItwRp4VCGXV0ucI2S9xf2lgg-j2N_PH6PHXN30JFJJ1mOkoTgMaFQ7s8UHP6E6J0g1WJkc1faw2S8VtMe6SdHQvDmvFS9dMEU7WNCAtU1pb2rO4WloZUfpg_7BRhwZ8nBltjr6gPY2QtJvr90U40w8Cblt8T2Uprxarl4ZrkOAnFMxm1ljaXntz5yCy4S6DcWxDK-jIioB6vZutmqj1Ks34L8bVftLH3RpTX7lEpMwrZDrPe5-KZG5gbpnElcKqDd451I_cBhI5Bwi1P6PpQ80LtWwRteQKQNy2IaH2-NzCy__O4ruxNfOBq941lGVWcTjqGzClvqoJE3Tvkw-_2e4a8JdBtkYFwciqWkuko2ygCjINsqcGdAWpGbkS9BsctuFN8z0AgOJi3E4DAiX5ldWNoCHZYok0pRnyuJs3bsA-OQwSQNJzgm46AdRjFy6VQYEft7nkGlvHZCSu57JXyXkYJ_CvRs6uN_7t9p-7z8zQdw4PWFXK6boKksQ-mAZSv_--b3HLFYVBx2oSpR4VBR07yJ8xI2Vqw18t41BVF69E_-ftyoxuXSDgHY3rc6jOpZs0od65s4VX8KatBiZ_GwNagvIW7311RltrYcBY-fCLi52zh_fHVTfm-PxkAS2aFe3f8INqAUsF-sdRCvNzib_-F2odw9JPAm9q93kgp-ETWkdLYELJaEcyD8J_h1tgUd25njqhASix_NjojAbzVAJihsxnNG0en-TBg5Awr_f95te9qItVdOLQ_280xB1zsQjO_CqE34Br6fwVU9aFX408lIX9xW3UGMfDlA6yaao6xx_Qxme0xhmXlYsL3ilpJ0C1htq88Vsvba3je-KGxKZe9q2QvHRw0FzdMjUTsio7xoGeG93uAAwrZy7LmiVL-eEeqa-81PDbjx1q54_ZXcn1oewIa46QipiRg32YLhn-6qLaKLphh48Rn-F-_JKoN6KhovUQl-T6Lwc24275T2e_FEOWadWP__6w0LVO3xT1qHnMewuJjRlicksvtB8_hhymKJfim245bbrtJd51mzXPUu-GV_oPU2ebFPX9AYg0ss6z1gcMObeFF2Etf6FVZys8iohiaDk4q1ufLInb7ZNTNeZtFxAUn68UXIxgrjPxHfFsAcLTBiVOo4HmRKlxSDOxsqqpwVSAivGhwZ3k0CUKQmmUm19r3vyQU0ETh5_RJ6pMD6MUz1WMn2ocoXGyqCn8vWFRhrqc8XHzRCSFGUl5y2EhcaHR5JbaUR1wwUKmfJz9QAAAAAAAAAAAAAAAAAAAAABwwWHiAn";

async fn spawn_golden_server(dir: &Path) -> (SocketAddr, AppState) {
    let hs512_path = dir.join("hs512.key");
    let pk_path = dir.join("mldsa65.pub");
    let kek_path = dir.join("kek");
    std::fs::write(&hs512_path, GOLDEN_HS512_KEY_HEX).unwrap();
    std::fs::write(&pk_path, GOLDEN_MLDSA65_PK_B64).unwrap();
    std::fs::write(&kek_path, generate_kek_b64()).unwrap();

    let cfg = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        control_listen: None,
        region: "us-east-1".into(),
        s3_domain: None,
        allowed_hosts: vec![],
        lifecycle_interval: None,
        tls: None,
        database: DatabaseConfig {
            url: format!("sqlite://{}?mode=rwc", dir.join("silo.db").display()),
        },
        storage: StorageConfig::Fs {
            path: dir.join("data"),
        },
        auth: AuthConfig {
            token: Some(TokenAuthConfig {
                hs512_secret_file: Some(hs512_path),
                mldsa65_secret_file: None,
                mldsa65_pubkey_file: Some(pk_path),
                hs256_secret_file: None,
                issuer: Some("https://auth.servworks.dev/".into()),
                audience: Some("bank".into()),
                require_registered_jti: false,
                ..TokenAuthConfig::default()
            }),
            proxy: None,
            s3: Some(S3AuthConfig {
                kek_file: kek_path,
                allow_sigv2: false,
                sts_default_ttl: std::time::Duration::from_secs(3600),
                sts_max_ttl: std::time::Duration::from_secs(43200),
                presign_max_ttl: std::time::Duration::from_secs(7 * 86400),
            }),
        },
    };
    let state = AppState::initialize(cfg).await.unwrap();
    let app = build_unified_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    (addr, state)
}

#[tokio::test]
async fn cross_service_golden_tokens_and_tombstone_revocation() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (addr, state) = spawn_golden_server(dir.path()).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let url = format!("http://{addr}/api/v1/auth/whoami");

    // Anonymous must return 401 (never 403).
    let anon = client.get(&url).send().await.unwrap();
    assert_eq!(anon.status(), StatusCode::UNAUTHORIZED);

    // Golden HS512 token accepted without prior local registration.
    let hs = client
        .get(&url)
        .bearer_auth(GOLDEN_HS512_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(hs.status(), StatusCode::OK);
    let body: serde_json::Value = hs.json().await.unwrap();
    assert_eq!(body["sub"], "alice");
    assert_eq!(body["admin"], false);
    assert_eq!(body["auth_method"], "jwt");
    assert_eq!(body["service"], "silo");

    // Golden ML-DSA-65 token accepted across services.
    let pq = client
        .get(&url)
        .bearer_auth(GOLDEN_MLDSA65_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(pq.status(), StatusCode::OK);
    let pq_body: serde_json::Value = pq.json().await.unwrap();
    assert_eq!(pq_body["sub"], "alice");
    assert_eq!(pq_body["service"], "silo");

    // External tombstone revocation rejects both tokens with 401.
    tokens::revoke(&state.db, "0195f3a4-0000-7000-8000-000000000001")
        .await
        .unwrap();
    let revoked_hs = client
        .get(&url)
        .bearer_auth(GOLDEN_HS512_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(revoked_hs.status(), StatusCode::UNAUTHORIZED);
    let revoked_pq = client
        .get(&url)
        .bearer_auth(GOLDEN_MLDSA65_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(revoked_pq.status(), StatusCode::UNAUTHORIZED);
    let _ = Arc::new(state);
}
