/* lang.c - the words of the agent's own windows, of the icon's menu and of its notifications,
 * in English, Japanese and Korean.
 *
 * As on the page (ui/lang.js): a sentence is written in English where it is said -
 * sd_tw(L"...") for the windows, sd_t("...") for the notification of a detection (UTF-8) - and
 * the two tables below hold what it is in Japanese and in Korean, under that same sentence. One
 * that is not in the table is said in English; ui/test/lang.test.js reads the sources and fails
 * for it, and for a wording that does not take the same values (%s, %d) in the same order.
 *
 * Which language: the one the person picked on the page ("Details"), which the page tells the
 * tray (POST /api/lang/..., kept for the person in HKCU\Software\sheepdog, "Lang"); else the
 * language Windows shows this person its own windows in; English when that is neither Japanese
 * nor Korean.
 *
 * What a rule found is brought by the rule in Japanese (ja = ...). Its English and Korean are
 * the page's own (ui/lang.js), copied into lang_rules.inc by tools/lang_rules.js.
 *
 * Words only: nothing here touches the driver, the network or the service. */
#define _CRT_SECURE_NO_WARNINGS
#include "sheepdog.h"
#include <string.h>
#include <wchar.h>

#pragma comment(lib, "advapi32.lib")

#define LANG_KEY   "Software\\sheepdog"
#define LANG_VALUE "Lang"

static const char* const CODES[SD_LANG_COUNT] = { "en", "ja", "ko" };
static int g_lang = -1;         /* not looked up yet */

const char* sd_lang_code(int lang) { return lang >= 0 && lang < SD_LANG_COUNT ? CODES[lang] : ""; }

int sd_lang_of(const char* code) {
    int i;
    for (i = 0; code && i < SD_LANG_COUNT; i++) if (strcmp(code, CODES[i]) == 0) return i;
    return -1;
}

/* of Windows' own language for this person, the one of ours it is (0x11 Japanese, 0x12 Korean) */
int sd_lang_from_os(unsigned langid) {
    switch (langid & 0x3ff) {
        case 0x11: return SD_LANG_JA;
        case 0x12: return SD_LANG_KO;
        default:   return SD_LANG_EN;
    }
}

/* what the person picked on the page: SD_LANG_*, or -1 = nothing (the language of Windows) */
int sd_lang_chosen(void) {
    char code[8];
    DWORD cb = sizeof code;
    if (RegGetValueA(HKEY_CURRENT_USER, LANG_KEY, LANG_VALUE, RRF_RT_REG_SZ, NULL, code, &cb) != ERROR_SUCCESS) return -1;
    code[sizeof code - 1] = 0;
    return sd_lang_of(code);
}

int sd_lang(void) {
    if (g_lang < 0) {
        int c = sd_lang_chosen();
        g_lang = c >= 0 ? c : sd_lang_from_os(GetUserDefaultUILanguage());
    }
    return g_lang;
}

/* the tests say which; -1 = look it up again */
void sd_lang_set(int lang) { g_lang = lang >= 0 && lang < SD_LANG_COUNT ? lang : -1; }

/* The page's choice: "en", "ja", "ko", or "auto" (none: the language of Windows again).
 * 0 = kept, and said from now on; -1 = not one of those (nothing is changed). */
int sd_lang_choose(const char* code) {
    int lang = sd_lang_of(code);
    HKEY k;
    if (lang < 0 && (!code || strcmp(code, "auto") != 0)) return -1;
    if (RegCreateKeyExA(HKEY_CURRENT_USER, LANG_KEY, 0, NULL, 0, KEY_SET_VALUE, NULL, &k, NULL) == ERROR_SUCCESS) {
        if (lang >= 0) RegSetValueExA(k, LANG_VALUE, 0, REG_SZ, (const BYTE*)CODES[lang], 3);
        else           RegDeleteValueA(k, LANG_VALUE);
        RegCloseKey(k);
    }
    g_lang = lang >= 0 ? lang : sd_lang_from_os(GetUserDefaultUILanguage());   /* (also when it could not be kept: for as long as this runs) */
    return 0;
}

typedef struct { const wchar_t* w[SD_LANG_COUNT]; } WordsW;
typedef struct { const char* w[SD_LANG_COUNT]; } Words8;

/* { English as it is written where it is said, Japanese, Korean } */
static const WordsW WIDE[] = {
    { L"This PC is protected",
      L"守られています",
      L"이 PC는 보호되고 있습니다" },
    { L"Suspicious activity was found",
      L"不審な動きを見つけました",
      L"의심스러운 동작을 발견했습니다" },
    { L"This PC is disconnected from the network",
      L"ネットワークから切り離しています",
      L"네트워크에서 분리되어 있습니다" },
    { L"The registration is no longer valid",
      L"登録が無効になっています",
      L"등록이 무효화되었습니다" },
    { L"Not registered yet",
      L"まだ登録されていません",
      L"아직 등록되지 않았습니다" },
    { L"Monitoring has stopped",
      L"見守りが止まっています",
      L"모니터링이 중지되었습니다" },
    { L"Resume notifications (off until %ls)",
      L"通知を再開する (%ls まで止めています)",
      L"알림 다시 켜기 (%ls까지 꺼져 있음)" },
    { L"Turn off notifications for %d hours",
      L"通知を %d 時間止める",
      L"%d시간 동안 알림 끄기" },
    { L"Open sheepdog",
      L"sheepdog を開く",
      L"sheepdog 열기" },
    { L"The status page cannot be opened.\n\nOther apps are using the addresses the page needs (ten ports from 27604 on 127.0.0.1). Restarting the PC may fix this.\n\nMonitoring itself runs separately from this page. The shield icon next to the clock shows its state.",
      L"状態の画面を開けません。\n\n画面のための場所 (127.0.0.1 の 27604 番から 10 個) を、ほかのアプリが使っています。パソコンを再起動すると、直ることがあります。\n\n見守りそのものは、この画面とは別に動いています。時計の横の盾のアイコンで状態が分かります。",
      L"상태 화면을 열 수 없습니다.\n\n화면에 필요한 주소(127.0.0.1의 27604번부터 10개)를 다른 앱이 사용하고 있습니다. PC를 다시 시작하면 해결될 수 있습니다.\n\n모니터링 자체는 이 화면과 별도로 작동합니다. 시계 옆의 방패 아이콘으로 상태를 알 수 있습니다." },
    { L"sheepdog: disconnected from the network",
      L"sheepdog: ネットワークから切り離しています",
      L"sheepdog: 네트워크에서 분리되어 있습니다" },
    { L"This PC was disconnected from the admin page. Do not turn it off. To reconnect it, open the admin page on another device.",
      L"管理画面から切り離しています。電源は切らないでください。解除は、ほかの機器で管理画面を開いて行います。",
      L"관리 화면에서 분리했습니다. 전원은 끄지 마세요. 해제는 다른 기기에서 관리 화면을 열어서 합니다." },
    { L"Call %s (%s). Do not turn off the PC.",
      L"%sさん(%s)に電話してください。電源は切らないでください。",
      L"%s 님(%s)에게 전화해 주세요. 전원은 끄지 마세요." },
    { L"Contact %s. Do not turn off the PC.",
      L"%sさんに連絡してください。電源は切らないでください。",
      L"%s 님에게 연락해 주세요. 전원은 끄지 마세요." },
    { L"Call your administrator (%s). Do not turn off the PC.",
      L"担当者(%s)に電話してください。電源は切らないでください。",
      L"담당자(%s)에게 전화해 주세요. 전원은 끄지 마세요." },
    { L"Contact your administrator. Do not turn off the PC.",
      L"担当者に連絡してください。電源は切らないでください。",
      L"담당자에게 연락해 주세요. 전원은 끄지 마세요." },
    { L"Message from %s, your administrator",
      L"担当の%sさんからのお知らせ",
      L"담당자 %s 님의 알림" },
    { L"Message from your administrator",
      L"担当者からのお知らせ",
      L"담당자의 알림" },
    { L"A device seen for the first time was blocked",
      L"初めて見る機器をブロックしました",
      L"처음 보는 기기를 차단했습니다" },
    { L"A device seen for the first time connected to the network",
      L"初めて見る機器が、ネットワークにつながりました",
      L"처음 보는 기기가 네트워크에 연결되었습니다" },
    { L"%ls is set to \"Prevent from starting\" on the admin page, so it was stopped when it started. To use it, release it on the admin page.",
      L"管理画面で「起動させない」にしている %ls が起動したので、止めました。使うときは、管理画面で解除してください。",
      L"관리 화면에서 \"실행 차단\"으로 설정한 %ls이(가) 실행되어 중지했습니다. 사용하려면 관리 화면에서 해제해 주세요." },
    { L"Your administrator has set %ls to \"Prevent from starting\", so it was stopped when it started. If you need to use it, ask your administrator.",
      L"担当者が「起動させない」にしている %ls が起動したので、止めました。使う必要があるときは、担当者に相談してください。",
      L"담당자가 \"실행 차단\"으로 설정한 %ls이(가) 실행되어 중지했습니다. 사용해야 한다면 담당자에게 문의해 주세요." },
    { L"%ls is set to \"Prevent from starting\", so it was stopped when it started. To release it, go to \"Running apps\" in sheepdog.",
      L"「起動させない」にしてある %ls が起動したので、止めました。解除するときは、sheepdog の「実行中のアプリ」から。",
      L"\"실행 차단\"으로 설정한 %ls이(가) 실행되어 중지했습니다. 해제하려면 sheepdog의 \"실행 중인 앱\"에서 하세요." },
    { L"An app was stopped from starting",
      L"アプリの起動を止めました",
      L"앱 실행을 중지했습니다" },
    { L"This PC was disconnected from the network",
      L"ネットワークから切り離しました",
      L"네트워크에서 분리했습니다" },
    { L"sheepdog: %ls (notifications off until %ls)",
      L"sheepdog: %ls (通知は %ls まで止めています)",
      L"sheepdog: %ls (알림은 %ls까지 꺼져 있음)" },
    { L"needs attention",
      L"確認してください",
      L"확인이 필요합니다" },
    { L"protected",
      L"守られています",
      L"보호되고 있습니다" },
    { L"sheepdog: needs attention",
      L"sheepdog: 確認してください",
      L"sheepdog: 확인이 필요합니다" },
    { L"sheepdog: protected",
      L"sheepdog: 守られています",
      L"sheepdog: 보호되고 있습니다" },
    { L"The server cannot be reached. Check that this PC is connected to the internet and try again.",
      L"サーバにつながりません。インターネットにつながっているか確かめて、もう一度試してください。",
      L"서버에 연결할 수 없습니다. 인터넷에 연결되어 있는지 확인하고 다시 시도해 주세요." },
    { L"This code cannot be used. Ask your administrator for a new code.",
      L"このコードは使えません。担当者に新しいコードをもらってください。",
      L"이 코드는 사용할 수 없습니다. 담당자에게 새 코드를 받으세요." },
    { L"The settings could not be saved. Run this as an administrator.",
      L"設定を保存できませんでした。管理者として実行してください。",
      L"설정을 저장하지 못했습니다. 관리자 권한으로 실행해 주세요." },
    { L"The server address is not in a safe form (https://). Please tell your administrator.",
      L"サーバのアドレスが安全な形 (https://) ではありません。担当者に知らせてください。",
      L"서버 주소가 안전한 형식(https://)이 아닙니다. 담당자에게 알려 주세요." },
    { L"Some files are missing from this folder. Extract the whole folder you received and try again.",
      L"このフォルダにはファイルが足りません。受け取ったフォルダをまるごと取り出してから、もう一度試してください。",
      L"이 폴더에 파일이 부족합니다. 받은 폴더를 통째로 꺼낸 후 다시 시도해 주세요." },
    { L"The app could not be installed. Try again, and if it still fails, tell your administrator.",
      L"アプリを入れられませんでした。もう一度試して、だめなら担当者に知らせてください。",
      L"앱을 설치하지 못했습니다. 다시 시도해도 안 되면 담당자에게 알려 주세요." },
    { L"Monitoring could not be started. Try again, and if it still fails, tell your administrator.",
      L"見守りを始められませんでした。もう一度試して、だめなら担当者に知らせてください。",
      L"모니터링을 시작하지 못했습니다. 다시 시도해도 안 되면 담당자에게 알려 주세요." },
    { L"The last removal has not finished yet. Restart the PC and try again.",
      L"前の取り外しがまだ終わっていません。パソコンを再起動してから、もう一度試してください。",
      L"이전 제거가 아직 끝나지 않았습니다. PC를 다시 시작한 후 다시 시도해 주세요." },
    { L"Registration failed. Please tell your administrator.",
      L"登録できませんでした。担当者に知らせてください。",
      L"등록하지 못했습니다. 담당자에게 알려 주세요." },
    { L"Enter the server address.",
      L"サーバのアドレスを入れてください。",
      L"서버 주소를 입력해 주세요." },
    { L"Enter the registration code.",
      L"登録コードを入れてください。",
      L"등록 코드를 입력해 주세요." },
    { L"Registering…",
      L"登録しています…",
      L"등록하는 중…" },
    { L"Try again",
      L"もう一度試してください",
      L"다시 시도해 주세요" },
    { L"The registration is done. You do not need to enter the code again.",
      L"登録は済んでいます。コードを入れ直す必要はありません。",
      L"등록은 완료되었습니다. 코드를 다시 입력할 필요가 없습니다." },
    { L"Retry",
      L"もう一度試す",
      L"다시 시도" },
    { L"Enter the registration code",
      L"登録コードを入れてください",
      L"등록 코드 입력" },
    { L"The invitation you received has already been used or has expired. Ask your administrator for a registration code or a new invitation.",
      L"届いた案内は、もう使われているか、期限が切れています。担当者から登録コードか新しい案内を受け取ってください。",
      L"받은 안내는 이미 사용되었거나 기한이 지났습니다. 담당자에게 등록 코드나 새 안내를 받으세요." },
    { L"Registered",
      L"登録できました",
      L"등록되었습니다" },
    { L"Reinstalled",
      L"入れ直しました",
      L"다시 설치했습니다" },
    { L"The PC is registered, but monitoring has not started yet. Please tell your administrator.",
      L"登録はできましたが、見守りをまだ始められていません。担当者に知らせてください。",
      L"등록은 되었지만 모니터링을 아직 시작하지 못했습니다. 담당자에게 알려 주세요." },
    { L"Monitoring of this PC has started. A shield icon appears next to the clock. Normally you do not need to do anything.",
      L"このパソコンの見守りを始めました。時計の横に盾のアイコンが出ます。ふだんは何もしなくて大丈夫です。",
      L"이 PC의 모니터링을 시작했습니다. 시계 옆에 방패 아이콘이 나타납니다. 평소에는 아무것도 하지 않으셔도 됩니다." },
    { L"Monitoring of this PC has started. From the next time you sign in, a shield icon appears next to the clock. Normally you do not need to do anything.",
      L"このパソコンの見守りを始めました。次にサインインしたときから、時計の横に盾のアイコンが出ます。ふだんは何もしなくて大丈夫です。",
      L"이 PC의 모니터링을 시작했습니다. 다음에 로그인할 때부터 시계 옆에 방패 아이콘이 나타납니다. 평소에는 아무것도 하지 않으셔도 됩니다." },
    { L"Close",
      L"閉じる",
      L"닫기" },
    { L"Reinstalling sheepdog",
      L"sheepdog を入れ直します",
      L"sheepdog 다시 설치" },
    { L"Installing sheepdog",
      L"sheepdog を入れています",
      L"sheepdog 설치 중" },
    { L"This PC is already registered. The registration is kept, so no registration code is needed.",
      L"このパソコンは登録済みです。登録はそのまま引き継ぐので、登録コードは要りません。",
      L"이 PC는 이미 등록되어 있습니다. 등록은 그대로 유지되므로 등록 코드가 필요 없습니다." },
    { L"This is the code you received from your administrator.",
      L"担当者から受け取ったコードです。",
      L"담당자에게 받은 코드입니다." },
    { L"Register in the browser",
      L"ブラウザーで登録してください",
      L"브라우저에서 등록해 주세요" },
    { L"Waiting for the registration…",
      L"登録を待っています…",
      L"등록을 기다리는 중…" },
    { L"The server address is not in a safe form (https://). Please contact sheepdog support.",
      L"サーバのアドレスが安全な形式 (https://) ではありません。sheepdog サポートに連絡してください。",
      L"서버 주소가 안전한 형식(https://)이 아닙니다. sheepdog 지원에 문의해 주세요." },
    { L"The app could not be installed. Try again, and if it still fails, contact sheepdog support.",
      L"アプリを入れられませんでした。もう一度試して、だめなら sheepdog サポートに連絡してください。",
      L"앱을 설치하지 못했습니다. 다시 시도해 보고, 그래도 안 되면 sheepdog 지원에 문의해 주세요." },
    { L"Monitoring could not be started. Try again, and if it still fails, contact sheepdog support.",
      L"見守りを始められませんでした。もう一度試して、だめなら sheepdog サポートに連絡してください。",
      L"모니터링을 시작하지 못했습니다. 다시 시도해 보고, 그래도 안 되면 sheepdog 지원에 문의해 주세요." },
    { L"Registration failed. Please contact sheepdog support.",
      L"登録できませんでした。sheepdog サポートに連絡してください。",
      L"등록하지 못했습니다. sheepdog 지원에 문의해 주세요." },
    { L"The PC is registered, but monitoring has not started yet. Restart the PC, and if it still has not started, contact sheepdog support.",
      L"登録はできましたが、見守りをまだ始められていません。パソコンを再起動し、それでも始まらなければ sheepdog サポートに連絡してください。",
      L"등록은 되었지만 모니터링을 아직 시작하지 못했습니다. PC를 다시 시작하고, 그래도 시작되지 않으면 sheepdog 지원에 문의해 주세요." },
    { L"Next",
      L"次へ",
      L"다음" },
    { L"Back",
      L"戻る",
      L"뒤로" },
    { L"Cancel",
      L"キャンセル",
      L"취소" },
    { L"Install",
      L"インストール",
      L"설치" },
    { L"PC monitoring",
      L"パソコンの見守り",
      L"PC 모니터링" },
    { L"How it is used",
      L"使い方",
      L"사용 방법" },
    { L"License",
      L"使用許諾",
      L"사용 허락" },
    { L"Confirmation",
      L"確認",
      L"확인" },
    { L"Registration",
      L"登録",
      L"등록" },
    { L"Installation",
      L"インストール",
      L"설치" },
    { L"Finished",
      L"完了",
      L"완료" },
    { L"How do you use this PC?",
      L"このパソコンの使い方を選んでください",
      L"이 PC를 어떻게 사용하시나요?" },
    { L"sheepdog watches this PC and tells you when it finds suspicious activity.",
      L"sheepdog は、このパソコンを見守り、不審な動きを見つけたときに知らせます。",
      L"sheepdog은 이 PC를 지켜보고 의심스러운 움직임을 발견하면 알려 드립니다." },
    { L"The registration of this PC cannot be used right now. Register it again. Choose how it is used.",
      L"このパソコンの登録は、いま使えません。もう一度登録します。使い方を選んでください。",
      L"이 PC의 등록은 지금 사용할 수 없습니다. 다시 등록해 주세요. 사용 방법을 선택해 주세요." },
    { L"Do you want to register?",
      L"登録するかどうかを選んでください",
      L"등록할지 선택해 주세요" },
    { L"You can use sheepdog without registering. If you register, you can also see the latest information on the admin page.",
      L"登録しなくても使えます。登録すると、管理画面で最新の情報にアクセスできます。",
      L"등록하지 않아도 사용할 수 있습니다. 등록하면 관리 화면에서 최신 정보에 액세스할 수 있습니다." },
    { L"Use it without registering",
      L"登録しないで使う",
      L"등록하지 않고 사용" },
    { L"Register and use it",
      L"登録して使う",
      L"등록하고 사용" },
    { L"No email address is needed. What was found stays on this PC only.",
      L"メールアドレスは要りません。見つかったことは、このパソコンの中だけに残ります。",
      L"이메일 주소가 필요 없습니다. 발견한 내용은 이 PC 안에만 남습니다." },
    { L"You register with an email address. You can also see what was found from a phone, and you are told by email.",
      L"メールアドレスで登録します。見つかったことをスマートフォンなどからも見られ、メールでも知らせます。",
      L"이메일 주소로 등록합니다. 발견한 내용을 스마트폰 등에서도 볼 수 있고 이메일로도 알려 드립니다." },
    { L"Some of what is found reaches only those who registered. You can also register later.",
      L"見つかったことの一部は、登録した場合だけ届きます。あとから登録することもできます。",
      L"발견한 내용 중 일부는 등록한 경우에만 전달됩니다. 나중에 등록할 수도 있습니다." },
    { L"I agree to the sending of the version, to receive updates",
      L"更新を受け取るために、版の情報を送ることに同意します",
      L"업데이트를 받기 위해 버전 정보를 보내는 데 동의합니다" },
    { L"What is sent: a number given to this PC for updates, and the versions of the app and its detection definitions. The device name and what was found are not sent.",
      L"送るのは、更新のためにこのパソコンに付ける番号と、アプリと検出の定義データの版だけです。デバイス名や、見つかったことは送りません。",
      L"보내는 것은 업데이트를 위해 이 PC에 붙이는 번호와, 앱과 탐지 정의 데이터의 버전뿐입니다. 기기 이름이나 발견한 내용은 보내지 않습니다." },
    { L"Installed",
      L"インストールできました",
      L"설치했습니다" },
    { L"The app is installed, but monitoring has not started yet. Restart the PC, and if it still has not started, contact sheepdog support.",
      L"インストールはできましたが、見守りをまだ始められていません。パソコンを再起動し、それでも始まらなければ sheepdog サポートに連絡してください。",
      L"설치는 했지만 모니터링을 아직 시작하지 못했습니다. PC를 다시 시작하고, 그래도 시작되지 않으면 sheepdog 지원에 연락해 주세요." },
    { L"Personal use",
      L"個人で使う",
      L"개인으로 사용" },
    { L"Organization or work account: I have a registration code",
      L"組織・職場アカウントで使う (登録コードを持っている)",
      L"조직·직장 계정으로 사용 (등록 코드가 있음)" },
    { L"Organization or work account: for the first time",
      L"組織・職場アカウントで使う (初めて)",
      L"조직·직장 계정으로 사용 (처음)" },
    { L"For your own PC. You see what was found yourself. No registration code is needed.",
      L"自分のパソコン向けです。見つかったことは自分で確かめます。登録コードは要りません。",
      L"내 PC용입니다. 발견된 내용은 직접 확인합니다. 등록 코드는 필요 없습니다." },
    { L"Enter the registration code you received from your administrator.",
      L"担当者から受け取った登録コードを入れます。",
      L"담당자에게 받은 등록 코드를 입력합니다." },
    { L"Register the organization in the browser. It is free to start. You become its administrator, and this PC is the first one.",
      L"ブラウザーで組織を登録します。無料で始められます。登録した方が管理者になり、このパソコンが 1 台目になります。",
      L"브라우저에서 조직을 등록합니다. 무료로 시작할 수 있습니다. 등록한 분이 관리자가 되고, 이 PC가 첫 번째 PC가 됩니다." },
    { L"License agreement",
      L"使用許諾契約書",
      L"사용 허락 계약서" },
    { L"Read the agreement, and go on if you agree.",
      L"内容を読んで、同意できるときに進んでください。",
      L"내용을 읽고 동의하시면 계속해 주세요." },
    { L"You can install it with the invitation you received. There is no code to enter. Read the agreement, and go on if you agree.",
      L"受け取った案内で入れられます。コードの入力は要りません。内容を読んで、同意できるときに進んでください。",
      L"받은 초대로 설치할 수 있습니다. 코드를 입력할 필요가 없습니다. 내용을 읽고 동의하시면 계속해 주세요." },
    { L"I agree to the license agreement",
      L"使用許諾契約書に同意します",
      L"사용 허락 계약서에 동의합니다" },
    { L"Please confirm",
      L"確かめてください",
      L"확인해 주세요" },
    { L"Read each one and tick it.",
      L"1 つずつ読んで、チェックを付けてください。",
      L"하나씩 읽고 체크해 주세요." },
    { L"Read each one and tick it. The last one is up to you.",
      L"1 つずつ読んで、チェックを付けてください。最後の 1 つは任意です。",
      L"하나씩 읽고 체크해 주세요. 마지막 항목은 선택 사항입니다." },
    { L"This PC is mine, or its owner has agreed",
      L"自分のパソコンか、持ち主の同意をもらっています",
      L"내 PC이거나 소유자의 동의를 받았습니다" },
    { L"Do not install it on somebody else's PC without telling them.",
      L"ほかの人のパソコンに、黙って入れないでください。",
      L"다른 사람의 PC에 몰래 설치하지 마세요." },
    { L"I may install this on this PC",
      L"このパソコンに入れる許可をもらっています",
      L"이 PC에 설치할 허락을 받았습니다" },
    { L"It is a PC of the organization, and I was told to by the organization or decide for it.",
      L"組織のパソコンで、組織から指示を受けているか、自分が組織として決められます。",
      L"조직의 PC이며, 조직의 지시를 받았거나 본인이 조직을 대표해 결정할 수 있습니다." },
    { L"I agree to the sending of device information, to check suspicious activity",
      L"不審な動きを確かめるために、デバイス情報を送ることに同意します",
      L"의심스러운 움직임을 확인하기 위해 기기 정보를 보내는 것에 동의합니다" },
    { L"What is sent: the device name, the monitoring state, and what was suspicious (app, command, script excerpt, address). Passwords and other typed text, document and mail contents, and the screen are not collected.",
      L"送るのは、デバイス名、見守りの状態、不審な動きの内容 (アプリの名前、命令の文、スクリプトの一部、つないだ先など) です。パスワードなどの入力した文字、文書やメールの中身、画面は集めません。",
      L"보내는 것은 기기 이름, 모니터링 상태, 의심스러운 움직임의 내용(앱 이름, 명령문, 스크립트의 일부, 연결한 곳 등)입니다. 비밀번호 등 입력한 글자, 문서나 메일의 내용, 화면은 수집하지 않습니다." },
    { L"What is sent: the device name, its user's name, the monitoring state, and what was suspicious (app, command, script excerpt, address). Passwords and other typed text, document and mail contents, and the screen are not collected.",
      L"送るのは、デバイス名、使う人の名前、見守りの状態、不審な動きの内容 (アプリの名前、命令の文、スクリプトの一部、つないだ先など) です。パスワードなどの入力した文字、文書やメールの中身、画面は集めません。",
      L"보내는 것은 기기 이름, 사용하는 사람의 이름, 모니터링 상태, 의심스러운 움직임의 내용(앱 이름, 명령문, 스크립트의 일부, 연결한 곳 등)입니다. 비밀번호 등 입력한 글자, 문서나 메일의 내용, 화면은 수집하지 않습니다." },
    { L"Suspicious code and file names help to respond to new attacks. sheepdog support looks at them after names are made anonymous as far as possible. The same protection reaches you if you do not help, and you can stop at any time.",
      L"不審なコードやファイル名を、新しい手口への対応に役立てます。名前などは、可能な限り匿名にしてから sheepdog サポートが確かめます。協力しなくても同じ守りが届き、いつでもやめられます。",
      L"의심스러운 코드나 파일 이름을 새로운 수법에 대응하는 데 활용합니다. 이름 등은 가능한 한 익명으로 바꾼 뒤 sheepdog 지원팀이 확인합니다. 협력하지 않아도 같은 보호를 받으며 언제든지 그만둘 수 있습니다." },
    { L"Help improve detection (optional)",
      L"検出の改善に協力する (任意)",
      L"탐지 개선에 협력하기 (선택)" },
    { L"The people who use this PC know about it",
      L"このパソコンを使う人に伝えてあります",
      L"이 PC를 사용하는 사람에게 알렸습니다" },
    { L"On the admin page, administrators can see what was suspicious, the running apps and the monitoring record, and can end apps or disconnect the PC.",
      L"担当者は管理画面で、不審な動き、実行中のアプリ、見守りの記録を見られます。アプリを終わらせることや、ネットワークから切り離すこともできます。",
      L"담당자는 관리 화면에서 의심스러운 움직임, 실행 중인 앱, 모니터링 기록을 볼 수 있습니다. 앱을 종료하거나 네트워크에서 분리할 수도 있습니다." },
    { L"Whether to help improve detection is decided by the administrators on the admin page.",
      L"「検出の改善に協力する」かどうかは、担当者が管理画面で決めます。",
      L"\"탐지 개선에 협력하기\" 여부는 담당자가 관리 화면에서 정합니다." },
    { L"Register your organization",
      L"組織を登録します",
      L"조직을 등록합니다" },
    { L"You make a login for the admin page, where you see what was found. No registration code is needed.",
      L"見つかったことを見る「管理画面」のログインを作ります。登録コードは要りません。",
      L"발견된 내용을 보는 \"관리 화면\"의 로그인을 만듭니다. 등록 코드는 필요 없습니다." },
    { L"You register the organization in the browser and become its administrator. This PC is the first one.",
      L"ブラウザーで組織を登録して、管理者になります。このパソコンが 1 台目になります。",
      L"브라우저에서 조직을 등록하고 관리자가 됩니다. 이 PC가 첫 번째 PC가 됩니다." },
    { L"Register on the page that opened, and the installation goes on by itself.",
      L"開いたページで登録してください。済むと、インストールが自動で始まります。",
      L"열린 페이지에서 등록해 주세요. 끝나면 설치가 자동으로 시작됩니다." },
    { L"1.  Press “Open the page”. The page opens in your browser.\n\n2.  Enter your name, email address and a password, and register. If you have registered before, log in.\n\n3.  This window then goes on by itself.",
      L"1.  「登録ページを開く」を押すと、ブラウザーでページが開きます。\n\n2.  名前、メールアドレス、パスワードを入れて登録します。登録したことがある方は、ログインします。\n\n3.  済むと、この窓が自動で続きを進めます。",
      L"1.  \"등록 페이지 열기\"를 누르면 브라우저에서 페이지가 열립니다.\n\n2.  이름, 이메일 주소, 비밀번호를 입력하고 등록합니다. 이미 등록하신 분은 로그인합니다.\n\n3.  끝나면 이 창이 자동으로 계속 진행합니다." },
    { L"Open the page",
      L"登録ページを開く",
      L"등록 페이지 열기" },
    { L"Open the page again",
      L"もう一度ページを開く",
      L"페이지 다시 열기" },
    { L"Check that the page shows the same number.",
      L"ページに同じ番号が出ていることを確かめてください",
      L"페이지에 같은 번호가 표시되는지 확인해 주세요" },
    { L"The time has run out. Open the page again.",
      L"時間が切れました。もう一度ページを開いてください。",
      L"시간이 지났습니다. 페이지를 다시 열어 주세요." },
    { L"The registration on the page can no longer be used. Open the page again.",
      L"ページでの登録が使えなくなりました。もう一度ページを開いてください。",
      L"페이지에서 한 등록을 더 이상 사용할 수 없습니다. 페이지를 다시 열어 주세요." },
    { L"This server cannot register a PC without a code yet. Get a registration code on the admin page, and enter it under “I have a registration code”.",
      L"このサーバは、コードなしの登録にまだ対応していません。管理画面で登録コードを出し、「登録コードを持っている」を選んで入れてください。",
      L"이 서버는 아직 코드 없는 등록을 지원하지 않습니다. 관리 화면에서 등록 코드를 발급받고 \"등록 코드가 있음\"을 선택해 입력해 주세요." },
    { L"The browser could not be opened. Register on the admin page, get a registration code there, and enter it under “I have a registration code”.",
      L"ブラウザーを開けませんでした。管理画面で登録して登録コードを出し、「登録コードを持っている」を選んで入れてください。",
      L"브라우저를 열 수 없습니다. 관리 화면에서 등록해 등록 코드를 발급받고 \"등록 코드가 있음\"을 선택해 입력해 주세요." },
    { L"This takes about a minute. Please wait.",
      L"1 分ほどかかります。そのままお待ちください。",
      L"1분 정도 걸립니다. 잠시 기다려 주세요." },
    { L"Register this PC",
      L"このパソコンを登録する",
      L"이 PC 등록" },
    { L"Install the app",
      L"アプリを入れる",
      L"앱 설치" },
    { L"Start the monitoring",
      L"見守りを始める",
      L"모니터링 시작" },
    { L"Server address",
      L"サーバのアドレス",
      L"서버 주소" },
    { L"Registration code",
      L"登録コード",
      L"등록 코드" },
    { L"Register again with another registration code",
      L"別の登録コードで登録し直す",
      L"다른 등록 코드로 다시 등록" },
    { L"Reinstall",
      L"入れ直す",
      L"다시 설치" },
    { L"Enter a new registration code. If you leave it empty, the current registration is kept.",
      L"新しい登録コードを入れてください。空のままなら、いまの登録を引き継ぎます。",
      L"새 등록 코드를 입력해 주세요. 비워 두면 현재 등록을 유지합니다." },
    { L"sheepdog Setup",
      L"sheepdog のセットアップ",
      L"sheepdog 설치" },
    { L"Installing the app…",
      L"アプリを入れています…",
      L"앱을 설치하는 중…" },
    { L"Starting the monitoring…",
      L"見守りを始めています…",
      L"모니터링을 시작하는 중…" },
    { L"Remove sheepdog?\nIf you remove it, the monitoring of this PC stops.",
      L"sheepdog を取り外しますか?\n取り外すと、このパソコンの見守りが止まります。",
      L"sheepdog를 제거할까요?\n제거하면 이 PC의 모니터링이 중지됩니다." },
    { L"&Yes",
      L"はい(&Y)",
      L"예(&Y)" },
    { L"&No",
      L"いいえ(&N)",
      L"아니요(&N)" },
    { L"sheepdog could not be removed. Please tell your administrator.",
      L"取り外せませんでした。担当者に知らせてください。",
      L"제거하지 못했습니다. 담당자에게 알려 주세요." },
    { L"sheepdog was removed.\nThe removal is complete after you restart the PC.",
      L"sheepdog を取り外しました。\nパソコンを再起動すると、取り外しが完了します。",
      L"sheepdog를 제거했습니다.\nPC를 다시 시작하면 제거가 완료됩니다." },
    { L"sheepdog was removed.",
      L"sheepdog を取り外しました。",
      L"sheepdog를 제거했습니다." },
};

static const Words8 NARROW[] = {
    { "Recorded on this PC. Check \"Detection history\" in sheepdog.",
      "このパソコンに記録しました。sheepdog の「検出の履歴」で確かめてください。",
      "이 PC에 기록했습니다. sheepdog의 \"탐지 내역\"에서 확인해 주세요." },
    { "There was activity that matches the detection definitions",
      "検出の定義データに当てはまる動きがありました",
      "탐지 정의 데이터에 해당하는 동작이 있었습니다" },
    { "There are %d more.",
      "ほかに %d 件あります。",
      "그 밖에 %d건이 더 있습니다." },
    { "The test detection was recorded",
      "テスト検知を記録しました",
      "테스트 탐지를 기록했습니다" },
    { "Monitoring is working. A notice like this one also appears when suspicious activity is found.",
      "見守りは働いています。このお知らせは、不審な動きを見つけたときにも、このように出ます。",
      "모니터링이 작동하고 있습니다. 의심스러운 동작을 발견했을 때도 이와 같은 알림이 표시됩니다." },
    { "Suspicious activity was found",
      "不審な動きを見つけました",
      "의심스러운 동작을 발견했습니다" },
    { "There was activity to check",
      "確かめたい動きがありました",
      "확인이 필요한 동작이 있었습니다" },
    { "A dangerous script was stopped before it ran",
      "危険なスクリプトを、動く前に止めました",
      "위험한 스크립트를 실행 전에 중지했습니다" },
    { "The app that was to run it was closed.",
      "動かそうとしたアプリも閉じました。",
      "실행하려던 앱도 닫았습니다." },
    { "This app was stopped.",
      "このアプリは止めました。",
      "이 앱을 중지했습니다." },
    { "The record was sent to the admin page. You can keep working.",
      "管理画面に記録を送りました。作業は続けられます。",
      "관리 화면에 기록을 보냈습니다. 작업은 계속하셔도 됩니다." },
    { "The record was sent to %s, your administrator. You can keep working.",
      "担当の%sさんに記録を送りました。作業は続けられます。",
      "담당자 %s 님에게 기록을 보냈습니다. 작업은 계속하셔도 됩니다." },
    { "The record was sent to your administrator. You can keep working.",
      "担当者に記録を送りました。作業は続けられます。",
      "담당자에게 기록을 보냈습니다. 작업은 계속하셔도 됩니다." },
    { "The record has not reached the admin page yet. Check that this PC is connected to the internet.",
      "記録がまだ管理画面に届いていません。インターネットにつながっているか確かめてください。",
      "기록이 아직 관리 화면에 전달되지 않았습니다. 인터넷에 연결되어 있는지 확인해 주세요." },
    { "The record has not arrived yet. Please tell %s, your administrator.",
      "記録がまだ届いていません。担当の%sさんに知らせてください。",
      "기록이 아직 전달되지 않았습니다. 담당자 %s 님에게 알려 주세요." },
    { "The record has not arrived yet. Please tell your administrator.",
      "記録がまだ届いていません。担当者に知らせてください。",
      "기록이 아직 전달되지 않았습니다. 담당자에게 알려 주세요." },
    { "Recorded. If you do not recognize it, check \"Detection history\" in sheepdog.",
      "記録しました。心当たりがなければ、sheepdog の「検出の履歴」で確かめてください。",
      "기록했습니다. 짐작 가는 바가 없다면 sheepdog의 \"탐지 내역\"에서 확인해 주세요." },
    { "Recorded. If you do not recognize it, tell %s, your administrator.",
      "記録しました。心当たりがなければ、担当の%sさんに知らせてください。",
      "기록했습니다. 짐작 가는 바가 없다면 담당자 %s 님에게 알려 주세요." },
    { "Recorded. If you do not recognize it, tell your administrator.",
      "記録しました。心当たりがなければ、担当者に知らせてください。",
      "기록했습니다. 짐작 가는 바가 없다면 담당자에게 알려 주세요." },
    { ". ",
      "。",
      ". " },
    { " ",
      "",
      " " },
};

const wchar_t* sd_tw(const wchar_t* en) {
    int lang = sd_lang(), i;
    if (lang == SD_LANG_EN) return en;
    for (i = 0; i < (int)(sizeof WIDE / sizeof WIDE[0]); i++) if (wcscmp(WIDE[i].w[0], en) == 0) return WIDE[i].w[lang];
    return en;
}

const char* sd_t(const char* en) {
    int lang = sd_lang(), i;
    if (lang == SD_LANG_EN) return en;
    for (i = 0; i < (int)(sizeof NARROW / sizeof NARROW[0]); i++) if (strcmp(NARROW[i].w[0], en) == 0) return NARROW[i].w[lang];
    return en;
}

/* how many there are, and one of them: for the tests */
int sd_lang_words(int wide) { return wide ? (int)(sizeof WIDE / sizeof WIDE[0]) : (int)(sizeof NARROW / sizeof NARROW[0]); }

/* ---- what a rule found ---- */

typedef struct { const char* ja; const char* en; const char* en_solo; const char* ko; const char* ko_solo; } RuleWords;
static const RuleWords RULES[] = {
#include "lang_rules.inc"
};

/* What a rule found, in the person's language: `ja` and `title` are the rule's own (its sentence
 * in Japanese, its title in English). In Japanese: the sentence. In English and Korean: the
 * page's wording of that sentence; for a rule that came later (a newer pack of rules) its title.
 * "" when there is neither - the one who asks has a sentence for that. solo = one person's own
 * PC: a sentence that names the administrator has a second wording. */
void sd_rule_said(const char* ja, const char* title, int solo, char* out, int n) {
    int lang = sd_lang(), i;
    if (n <= 0) return;
    out[0] = 0;
    if (lang == SD_LANG_JA) { if (ja) sd_copy(out, n, ja); return; }
    for (i = 0; ja && ja[0] && i < (int)(sizeof RULES / sizeof RULES[0]); i++) {
        if (strcmp(RULES[i].ja, ja) != 0) continue;
        sd_copy(out, n, lang == SD_LANG_KO ? (solo ? RULES[i].ko_solo : RULES[i].ko) : (solo ? RULES[i].en_solo : RULES[i].en));
        return;
    }
    if (title) sd_copy(out, n, title);
}
