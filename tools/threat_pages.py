"""The pages about the ways of attack on the website: /threats and /threats/<name>.

    python tools/threat_pages.py            writes server/site/pages/threats/, the entries of server/site/pages.json
                                            and the titles in server/site/lang/ja.json and ko.json
    python tools/threat_pages.py --check    writes nothing; exit code 1 when a file is not what this would write

What people wrote is in tools/threats/ (one text file for each language, rules.txt with one line on each rule from
Sigma, pages.json with what belongs to which page); the rest is taken from rules/sheepdog.rules and
server/app/rule_texts.json, so run it again after the rules change. It stops when a rule from Sigma has no page.
"""
import collections
import html
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HERE = ROOT / "tools" / "threats"
SITE = ROOT / "server" / "site"
APP = ROOT / "server" / "app"
LANGS = ("ja", "en", "ko")
e = lambda s: html.escape(s, quote=False)

SAY = {
 "ja": dict(
  how="どんな手口か", usual="ふだんの操作のこともある", noidea="心当たりがないとき", can="sheepdog でできること",
  alerts="お知らせが出る動き", found="見つけた動き", do="お知らせに出る、すすめる対応",
  noalert="この手口だけを対象にした、お知らせが出る決まりは、いまはありません。下の「技術資料」にある動きを記録します。何かあったときに、管理画面で前後の流れを調べる手がかりになります。",
  after="気づいたあとにできること",
  did=["管理画面から、そのパソコンをネットワークから切り離せます。あとで元に戻せます。", "動いているアプリを終了し、ファイルを隔離できます。", "前後にパソコンで起きたことを、7 日前までさかのぼって調べられます。"],
  cannot="できないこと", cannot2="すべての攻撃を見つけられるわけではありません。ウイルス対策ソフトと更新、バックアップも続けてください。",
  tech="技術資料", totech="技術資料を見る (ATT&CK の番号、見ている動き、調べる所)", techlead="ここからは、パソコンを管理する方と技術者に向けた内容です。",
  attack="MITRE ATT&CK の番号", number="番号", name="名前", see="sheepdog が見ているもの", look="調べるときに見る所",
  kinds="見ている出来事: ", exes="条件に出てくる主なプログラム: ", loud="お知らせが出る決まり", rule="決まり", level="重さと知らせ方",
  quiet="記録する動き ({n} 件)", quietlead="お知らせは出さずに、記録と管理画面に残します。ふだんの操作と見分けにくいものが混ざっているためです。リンクの先に、もとの定義の条件があります。",
  by="作者", full="sheepdog での条件は、<a href=\"{u}/blob/main/rules/sheepdog.rules\" rel=\"noopener\">rules/sheepdog.rules</a> にすべて載っています。",
  sigma="この一覧の定義は、公開されている <a href=\"https://github.com/SigmaHQ/sigma\" rel=\"noopener\">Sigma</a> をもとに、sheepdog に合わせて変えたものです。ライセンスは <a href=\"https://github.com/SigmaHQ/Detection-Rule-License\" rel=\"noopener\">Detection Rule License 1.1</a> です。MITRE ATT&CK は The MITRE Corporation の登録商標です。",
  more="不審な動きが見つかったときの画面と、対応のしかた", clickfix="偽の「私はロボットではありません」から始まる手口 (クリックフィックス)", all="攻撃の手口の一覧",
  levels={"critical": "critical: パソコンの画面とメール", "high": "high: パソコンの画面とメール", "medium": "medium: パソコンの通知"},
  events={"process_creation": "アプリの起動と命令", "file_event": "ファイルの作成", "image_load": "部品 (DLL) の読み込み", "process_access": "ほかのアプリの中身の読み取り", "create_remote_thread": "ほかのアプリの中での処理の開始", "driver_load": "ドライバの読み込み", "registry_event": "レジストリの変更", "credential_read": "保存したパスワードのファイルの読み取り", "network_connection": "通信"},
  comma="、",
  steps=dict(
   cut=("パソコンをネットワークから切り離す", "ほかのパソコンや共有フォルダーへ広がるのを防ぎます。電源は切らないでください。手がかりが消えることがあります。"),
   host=("サーバーを管理している会社に知らせる", "止めるか切り離すかを、いっしょに決めます。記録 (ログ) を消さないように伝えてください。"),
   others=("ほかのパソコンでも同じことが起きていないか見る", "同じ利用者が使ったパソコンや、つながっている共有フォルダーから確かめます。"),
   **{"pass": ("パスワードを、別のパソコンから変える", "問題のあるパソコンで変えると、新しいパスワードも盗まれるおそれがあります。メールと管理者のものを先に変えます。")},
   backup=("別の場所に取ったバックアップが無事か確かめる", "つないだままのバックアップは、いったん外します。"),
   keep=("元のファイルやメールを、開かずに残しておく", "消してしまうと、どこから来たのかを調べられなくなります。"),
   entry=("心当たりのない登録を止める", "名前、作られた時刻、動かすファイルの場所を書き留めてから止めます。すぐに消すと、手がかりがなくなります。"),
   logs=("残っている記録を、別の場所に写す", "ルーターやサーバー、クラウドの記録も、古いものから消えていきます。早めに残します。"),
   expert=("専門の人に相談する", "契約している IT の会社や、警察のサイバー犯罪の相談窓口に連絡します。気づいた時刻と、したことを伝えます。")),
  index_how="sheepdog は、手口をどう見つけるか",
  index_text=["sheepdog は、パソコンで起きた動きを、約 {all} 本の決まりと照らし合わせます。攻撃らしさが強い動きは、パソコンの画面とメール、または通知で知らせます。",
              "公開されている Sigma の定義 {sigma} 件は、お知らせは出さずに記録します。ふだんの操作と見分けにくいものが混ざっているためです。何かあったときに、前後の流れをたどる手がかりになります。",
              "すべての攻撃を見つけたり、防いだりできるわけではありません。早く気づいて、広がる前に手を打つための道具です。"],
  groups={"in": "入り込む", "run": "命令を動かす", "stay": "居座る", "rights": "強い権限とパスワードを取る", "guard": "守りを外す", "spread": "調べる、広がる", "harm": "持ち出す、壊す"}),
 "en": dict(
  how="How it works", usual="It may be ordinary work", noidea="If you have no idea why it happened", can="What sheepdog can do",
  alerts="Activity that raises an alert", found="What was found", do="What the alert advises",
  noalert="There is no rule yet that raises an alert for this technique alone. The activity under “Technical notes” is recorded. If something happens, it helps to follow what came before and after on the admin page.",
  after="After you notice",
  did=["From the admin page you can disconnect the PC from the network, and undo it later.", "You can end a running app and quarantine its file.", "You can look back at what happened on the PC for up to 7 days."],
  cannot="What it cannot do", cannot2="It does not find every attack. Keep your antivirus software, updates and backups.",
  tech="Technical notes", totech="Go to the technical notes (ATT&CK numbers, what is watched, what to look at)", techlead="From here on, this is for people who manage PCs and for engineers.",
  attack="MITRE ATT&CK", number="ID", name="Name", see="What sheepdog watches", look="What to look at",
  kinds="Events: ", exes="Main programs in the conditions: ", loud="Rules that raise an alert", rule="Rule", level="Level and how you are told",
  quiet="Activity that is recorded ({n})", quietlead="No alert is raised; it stays in the record and on the admin page, because some of it is hard to tell from ordinary work. The links lead to the conditions of the original rules.",
  by="Author", full="The conditions used in sheepdog are all in <a href=\"{u}/blob/main/rules/sheepdog.rules\" rel=\"noopener\">rules/sheepdog.rules</a>.",
  sigma="The rules in this list are based on the public rules of <a href=\"https://github.com/SigmaHQ/sigma\" rel=\"noopener\">Sigma</a> and were changed for sheepdog. Their license is the <a href=\"https://github.com/SigmaHQ/Detection-Rule-License\" rel=\"noopener\">Detection Rule License 1.1</a>. MITRE ATT&CK is a registered trademark of The MITRE Corporation.",
  more="What you see and what to do when suspicious activity is found", clickfix="ClickFix: when it starts from a fake “I'm not a robot”", all="All techniques",
  levels={"critical": "critical: on the PC's screen and by email", "high": "high: on the PC's screen and by email", "medium": "medium: a notification on the PC"},
  events={"process_creation": "apps starting, and their commands", "file_event": "files being created", "image_load": "components (DLL) being loaded", "process_access": "reading inside other apps", "create_remote_thread": "code started inside other apps", "driver_load": "drivers being loaded", "registry_event": "registry changes", "credential_read": "reading files with saved passwords", "network_connection": "connections"},
  comma=", ",
  steps=dict(
   cut=("Disconnect the PC from the network", "This keeps it from spreading to other PCs and shared folders. Do not turn the PC off: clues may be lost."),
   host=("Tell the company that looks after the server", "Decide together whether to stop or disconnect it. Ask them not to delete the logs."),
   others=("See whether the same happened on other PCs", "Start with PCs that the same person used and with the shared folders they are connected to."),
   **{"pass": ("Change passwords from another PC", "If you change them on the affected PC, the new ones may be stolen too. Start with mail and administrators.")},
   backup=("Check that a backup kept elsewhere is safe", "Disconnect backups that are still attached."),
   keep=("Keep the original file or mail, without opening it", "If you delete it, nobody can find out where it came from."),
   entry=("Stop the entry you do not know", "Write down its name, when it was made and which file it runs, then stop it. Deleting it at once loses the clue."),
   logs=("Copy the remaining records to another place", "Records of routers, servers and cloud services disappear from the oldest on. Save them early."),
   expert=("Ask a specialist", "Contact your IT company or the police. Tell them when you noticed it and what you have done.")),
  index_how="How sheepdog finds them",
  index_text=["sheepdog compares what happens on the PC with about {all} rules. Activity that looks strongly like an attack is shown on the PC's screen and sent by email, or shown as a notification.",
              "{sigma} public rules of Sigma are recorded without an alert, because some of that activity is hard to tell from ordinary work. If something happens, they help to follow what came before and after.",
              "It cannot find or stop every attack. It is a tool for noticing early and acting before it spreads."],
  groups={"in": "Getting in", "run": "Running commands", "stay": "Staying", "rights": "Taking strong rights and passwords", "guard": "Turning off protection", "spread": "Looking around and spreading", "harm": "Stealing and destroying"}),
 "ko": dict(
  how="어떤 수법인가", usual="평소 작업일 수도 있습니다", noidea="짐작 가는 것이 없을 때", can="sheepdog가 할 수 있는 일",
  alerts="알림이 나오는 동작", found="발견한 동작", do="알림에 나오는 권장 대응",
  noalert="이 수법만을 대상으로 알림을 내는 규칙은 아직 없습니다. 아래 “기술 자료”에 있는 동작을 기록합니다. 무슨 일이 있었을 때 관리 화면에서 앞뒤 흐름을 조사하는 단서가 됩니다.",
  after="알아차린 뒤에 할 수 있는 일",
  did=["관리 화면에서 그 PC를 네트워크에서 분리할 수 있습니다. 나중에 되돌릴 수 있습니다.", "실행 중인 앱을 종료하고 파일을 격리할 수 있습니다.", "PC에서 앞뒤로 일어난 일을 7일 전까지 거슬러 조사할 수 있습니다."],
  cannot="할 수 없는 일", cannot2="모든 공격을 찾아낼 수 있는 것은 아닙니다. 백신과 업데이트, 백업도 계속해 주세요.",
  tech="기술 자료", totech="기술 자료 보기(ATT&CK 번호, 보는 동작, 조사할 곳)", techlead="여기부터는 PC를 관리하는 분과 기술자를 위한 내용입니다.",
  attack="MITRE ATT&CK 번호", number="번호", name="이름", see="sheepdog가 보는 것", look="조사할 때 볼 곳",
  kinds="보는 이벤트: ", exes="조건에 나오는 주요 프로그램: ", loud="알림이 나오는 규칙", rule="규칙", level="심각도와 알리는 방법",
  quiet="기록하는 동작({n}건)", quietlead="알림을 내지 않고 기록과 관리 화면에 남깁니다. 평소 작업과 구별하기 어려운 것이 섞여 있기 때문입니다. 링크를 열면 원래 규칙의 조건을 볼 수 있습니다.",
  by="작성자", full="sheepdog에서 쓰는 조건은 <a href=\"{u}/blob/main/rules/sheepdog.rules\" rel=\"noopener\">rules/sheepdog.rules</a>에 모두 실려 있습니다.",
  sigma="이 목록의 규칙은 공개된 <a href=\"https://github.com/SigmaHQ/sigma\" rel=\"noopener\">Sigma</a>를 바탕으로 sheepdog에 맞게 바꾼 것입니다. 라이선스는 <a href=\"https://github.com/SigmaHQ/Detection-Rule-License\" rel=\"noopener\">Detection Rule License 1.1</a>입니다. MITRE ATT&CK는 The MITRE Corporation의 등록 상표입니다.",
  more="수상한 동작이 발견되었을 때의 화면과 대응 방법", clickfix="가짜 ‘로봇이 아닙니다’에서 시작하는 수법(클릭픽스)", all="공격 수법 목록",
  levels={"critical": "critical: PC 화면과 메일", "high": "high: PC 화면과 메일", "medium": "medium: PC 알림"},
  events={"process_creation": "앱 실행과 명령", "file_event": "파일 생성", "image_load": "구성 요소(DLL) 읽기", "process_access": "다른 앱의 내부 읽기", "create_remote_thread": "다른 앱 안에서의 처리 시작", "driver_load": "드라이버 읽기", "registry_event": "레지스트리 변경", "credential_read": "저장된 비밀번호 파일 읽기", "network_connection": "통신"},
  comma=", ",
  steps=dict(
   cut=("PC를 네트워크에서 분리하기", "다른 PC나 공유 폴더로 퍼지는 것을 막습니다. 전원은 끄지 마세요. 단서가 사라질 수 있습니다."),
   host=("서버를 관리하는 회사에 알리기", "멈출지 분리할지 함께 정합니다. 기록(로그)을 지우지 말라고 전해 주세요."),
   others=("다른 PC에서도 같은 일이 없는지 보기", "같은 사용자가 쓴 PC와 연결된 공유 폴더부터 확인합니다."),
   **{"pass": ("다른 PC에서 비밀번호 바꾸기", "문제가 있는 PC에서 바꾸면 새 비밀번호도 빼앗길 수 있습니다. 메일과 관리자 비밀번호부터 바꿉니다.")},
   backup=("다른 곳에 둔 백업이 무사한지 확인하기", "연결된 채로 있는 백업은 일단 분리합니다."),
   keep=("원래 파일이나 메일을 열지 말고 남겨 두기", "지워 버리면 어디서 왔는지 조사할 수 없게 됩니다."),
   entry=("모르는 등록 항목을 멈추기", "이름, 만들어진 시각, 실행하는 파일의 위치를 적어 둔 뒤 멈춥니다. 바로 지우면 단서가 사라집니다."),
   logs=("남아 있는 기록을 다른 곳에 복사하기", "공유기, 서버, 클라우드의 기록도 오래된 것부터 사라집니다. 빨리 남겨 둡니다."),
   expert=("전문가와 상담하기", "계약한 IT 회사나 경찰에 연락합니다. 알아차린 시각과 한 일을 전합니다.")),
  index_how="sheepdog가 수법을 찾는 방법",
  index_text=["sheepdog는 PC에서 일어난 동작을 약 {all}개의 규칙과 비교합니다. 공격일 가능성이 높은 동작은 PC 화면과 메일, 또는 알림으로 알립니다.",
              "공개된 Sigma 규칙 {sigma}건은 알림 없이 기록합니다. 평소 작업과 구별하기 어려운 것이 섞여 있기 때문입니다. 무슨 일이 있었을 때 앞뒤 흐름을 따라가는 단서가 됩니다.",
              "모든 공격을 찾거나 막을 수 있는 것은 아닙니다. 빨리 알아차리고 퍼지기 전에 손쓰기 위한 도구입니다."],
  groups={"in": "들어오기", "run": "명령 실행하기", "stay": "계속 남기", "rights": "강한 권한과 비밀번호 빼앗기", "guard": "방어 끄기", "spread": "살피고 퍼지기", "harm": "빼내고 망가뜨리기"}),
}
INDEX = dict(
 en=("Techniques of attackers: a list, and how sheepdog finds them", "Attack techniques", "30 techniques of attackers, from mail attachments to ransomware, explained in everyday words, with technical notes on what sheepdog watches for each."),
 ja=("サイバー攻撃の手口の一覧と、sheepdog での見つけ方", "攻撃の手口", "メールの添付からランサムウェアまで、攻撃する人の 30 の手口を、ふだんの言葉で説明します。手口ごとに、sheepdog が見ている動きの技術資料があります。"),
 ko=("사이버 공격 수법 목록과 sheepdog가 찾는 방법", "공격 수법", "메일 첨부 파일부터 랜섬웨어까지 공격자의 30가지 수법을 쉬운 말로 설명합니다. 수법마다 sheepdog가 보는 동작의 기술 자료가 있습니다."))


def blocks(name):
    """{page: [line, ...]} of a file of tools/threats/."""
    out, now = collections.OrderedDict(), None
    for line in (HERE / name).read_text(encoding="utf-8").splitlines():
        if line.startswith("=== "):
            now = out.setdefault(line[4:].strip(), [])
        elif line.strip() and not line.startswith("#"):
            now.append(line)
    return out


def texts(lang):
    out = {}
    for page, lines in blocks(lang + ".txt").items():
        d = out[page] = collections.defaultdict(list)
        for line in lines:
            k, v = line.split(": ", 1)
            d[k].append(v)
        assert [len(d[k]) for k in "TSLN"] == [1] * 4 and d["H"] and d["X"] and d["C"] and d["K"], (lang, page)
    return out


def programs():
    """{id of a rule: the programs its conditions name}, without what the rule leaves out."""
    out = {}
    for block in (ROOT / "rules" / "sheepdog.rules").read_text(encoding="utf-8").split("\n[rule]\n")[1:]:
        rid, field, seen = "", "", []
        for line in block.splitlines():
            m = re.match(r"(\w+)\s*=\s*(.*)", line)
            if not m:
                continue
            k, v = m.groups()
            if k == "id":
                rid = v
            if k in ("match", "matchnot"):
                field = v.split("|")[0] if k == "match" else ""
            if k in ("match", "or") and field in ("Image", "ParentImage"):
                seen += re.findall(r"\\([\w.-]+\.exe)\b", v, re.I)
        out[rid] = {s.lower() for s in seen}
    return out


def build():
    """{path from the root: text}"""
    plan = json.loads((HERE / "pages.json").read_text(encoding="utf-8"))
    rules = json.loads((APP / "rule_texts.json").read_text(encoding="utf-8"))
    said = json.loads((APP / "lang" / "rule_said.json").read_text(encoding="utf-8"))
    dos = json.loads((APP / "lang" / "rule_do.json").read_text(encoding="utf-8"))
    names, words, exes = plan["attack_names"], {c: texts(c) for c in LANGS}, programs()
    order = [p for _, ps in plan["groups"] for p in ps]
    group = {p: g for g, ps in plan["groups"] for p in ps}
    sigma = collections.defaultdict(list)                       # title -> ids
    for rid, r in rules.items():
        if r.get("license"):
            sigma[r["title"]].append(rid)
    lines = {p: [[x.strip() for x in line.split(" | ")] for line in ls] for p, ls in blocks("rules.txt").items()}
    listed = [row[0] for rows in lines.values() for row in rows]
    wrong = [f"no page: {t}" for t in sigma if t not in set(listed)] + [f"not a rule: {t}" for t in listed if t not in sigma] \
        + [f"twice: {t}" for t, n in collections.Counter(listed).items() if n > 1] \
        + [f"no text ({c}): {p}" for c in LANGS for p in order if p not in words[c]] + [f"no list: {p}" for p in order if p not in lines]
    if wrong or len(set(order)) != len(lines):
        sys.exit("tools/threats/ does not match rules/sheepdog.rules:\n  " + "\n  ".join(wrong))

    def do(text, c):
        """What an alert advises, in a language: the parts of app/plain.py _split_do are the keys of rule_do.json."""
        parts = [x + "。" for x in text.split("。") if x.strip()]
        at = next((i for i, x in enumerate(parts) if x.endswith("ください。")), 0)
        both = [x for x in ("".join(parts[:at]), "".join(parts[at:])) if x]
        return "".join(both) if c == "ja" else " ".join(dos[x][c] for x in both)

    out = {}
    for c in LANGS:
        s, sep = SAY[c], SAY[c]["comma"]
        table = lambda head, rows: ('<div class="mscroll"><table class="plans versus"><thead><tr>' + "".join(f"<th>{e(h)}</th>" for h in head) + "</tr></thead><tbody>"
                                    + "".join("<tr><th>" + "</th><td>".join(row) + "</td></tr>" for row in rows) + "</tbody></table></div>")
        ul = lambda items: "<ul>" + "".join(f"<li>{e(x)}</li>" for x in items) + "</ul>"
        for p in order:
            w, h = words[c][p], ['{% from "_links.html" import to with context %}{# written by tools/threat_pages.py: change tools/threats/ and run it again #}']
            h.append(f'<p><a href="#tech">{e(s["totech"])}</a></p>')
            h += [f"<h2>{e(x)}</h2>" for x in w["Q"]] + [f"<p>{e(x)}</p>" for x in w["A"]]     # a page that a file of Windows is looked up on
            h += [f"<h2>{e(s['how'])}</h2>"] + [f"<p>{e(x)}</p>" for x in w["H"]]
            if p in ("mshta-and-help-files", "hidden-commands"):      # the two that a pasted command mostly is
                h.append(f"<p><a href=\"{{{{ to('/clickfix') }}}}\">{e(s['clickfix'])}</a></p>")
            h += [f"<h2>{e(s['usual'])}</h2>", f"<p>{e(w['N'][0])}</p>", f"<h2>{e(s['noidea'])}</h2>"]
            h.append('<ol class="fsteps">' + "".join(f"<li><b>{e(a)}</b><span>{e(b)}</span></li>" for a, b in (s["steps"][k] for k in plan["steps"][p].split())) + "</ol>")
            own = plan["alerts"].get(p, "").split()
            assert all(rules[i]["level"] != "low" and not rules[i].get("private") for i in own), p
            h.append(f"<h2>{e(s['can'])}</h2>")
            if own:
                rows = collections.OrderedDict()                 # two rules may say the same
                for i in own:
                    ja = rules[i]["ja"]
                    rows.setdefault(ja if c == "ja" else said[ja][c], do(rules[i]["do"], c))
                h += [f"<h3>{e(s['alerts'])}</h3>", table((s["found"], s["do"]), [(e(a), e(b)) for a, b in rows.items()])]
            else:
                h.append(f"<p>{e(s['noalert'])}</p>")
            h += [f"<h3>{e(s['after'])}</h3>", ul(s["did"]), f"<h3>{e(s['cannot'])}</h3>", f"<p>{e(' '.join(w['X']) if c != 'ja' else ''.join(w['X']))} {e(s['cannot2'])}</p>".replace("。 ", "。")]
            h.append(f"<p><a href=\"{{{{ to('/manual/found') }}}}\">{e(s['more'])}</a></p>")
            # ---- the second half
            h += [f'<h2 id="tech">{e(s["tech"])}</h2>', f"<p>{e(s['techlead'])}</p>", f"<h3>{e(s['attack'])}</h3>"]
            h.append(table((s["number"], s["name"]), [(f'<a href="https://attack.mitre.org/techniques/{i.replace(".", "/")}/" rel="noopener">{i}</a>', e(names[i])) for i in plan["attack"][p].split()]))
            ids = [i for row in lines[p] for i in sigma[row[0]]]
            kinds = collections.Counter(rules[i]["category"] for i in ids + own if rules[i]["category"] in s["events"])
            used = collections.Counter(x for t in lines[p] for x in set().union(*(exes.get(i, set()) for i in sigma[t[0]])))
            used.update(x for i in own for x in exes.get(i, set()))
            h += [f"<h3>{e(s['see'])}</h3>"] + [f"<p>{e(x)}</p>" for x in w["C"]]
            first = [x for x, n in sorted(used.items(), key=lambda t: (-t[1], t[0])) if n > 1][:14]
            h.append(f"<p>{e(s['kinds'])}{e(('; ' if c == 'en' else sep).join(s['events'][k] for k, _ in kinds.most_common()))}</p>")
            if len(first) > 2:
                h.append(f"<p>{e(s['exes'])}{e(sep.join(first))}</p>")
            h += [f"<h3>{e(s['look'])}</h3>", ul(w["K"])]
            if own:
                h += [f"<h3>{e(s['loud'])}</h3>", table((s["rule"], s["level"]), [(e(i), e(s["levels"][rules[i]["level"]])) for i in own if i in exes])]
            h += [f"<h3>{e(s['quiet'].format(n=len(lines[p])))}</h3>", f"<p>{e(s['quietlead'])}</p>"]
            li = []
            for t, ja, ko in lines[p]:
                r = rules[sigma[t][0]]
                link = f'<a href="{html.escape(r["source"])}" rel="noopener">{e(t)}</a>'
                ev = e(sep.join(dict.fromkeys(s["events"][rules[i]["category"]] for i in sigma[t])))
                who = f"{e(s['by'])}: {e(r['author'])}"
                li.append(f"<li><b>{link}</b><span>{ev}. {who}</span></li>" if c == "en" else f"<li><b>{e(ja if c == 'ja' else ko)}</b><span>{link}</span><span>{ev} / {who}</span></li>")
            h.append('<ul class="recs">' + "".join(li) + "</ul>")
            h.append("{% if site().source %}<p>" + s["full"].replace("{u}", "{{ site().source }}") + "</p>{% endif %}")
            h.append('<p class="muted">' + s["sigma"].replace("T&C", "T&amp;C") + "</p>")
            out[f"server/site/pages/threats/{p}/{c}.html"] = "\n".join(h) + "\n"
        h = ["{% from \"_links.html\" import to with context %}{# written by tools/threat_pages.py #}"]
        for g, ps in plan["groups"]:
            h.append(f'<h2 id="{g}">{e(s["groups"][g])}</h2>\n<dl class="flines">' + "".join(
                f"<div><dt><a href=\"{{{{ to('/threats/{p}') }}}}\">{e(words[c][p]['S'][0])}</a></dt><dd>{e(words[c][p]['L'][0])}</dd></div>" for p in ps) + "</dl>")
        h.append(f"<h2>{e(s['index_how'])}</h2>")
        h += [f"<p>{e(x.format(all=format(round(len(exes), -1), ','), sigma=len(sigma)))}</p>" for x in s["index_text"]]
        h.append('<p class="muted">' + s["sigma"].replace("T&C", "T&amp;C") + "</p>")
        h.append(f"<p><a href=\"{{{{ to('/manual/found') }}}}\">{e(s['more'])}</a></p>")
        out[f"server/site/pages/threats/{c}.html"] = "\n".join(h) + "\n"

    # ---- the list of pages and the titles
    old = json.loads((SITE / "pages.json").read_text(encoding="utf-8"))
    mine = lambda x: x["path"] == "/threats" or x["path"].startswith("/threats/")
    entry = lambda path, i, g, t: {"path": path, "template": "threat.html", "id": i, "updated": plan["updated"], **({"group": g} if g else {}), "short": t[1], "title": t[0], "about": t[2]}
    tri = lambda c, p: tuple(words[c][p][k][0] for k in "TSL")
    new = [entry("/threats", "threats", "", INDEX["en"])] + [entry(f"/threats/{p}", f"threats/{p}", group[p], tri("en", p)) for p in order]
    keep = [x for x in old if not mine(x)]
    one = lambda x: " " + json.dumps(x, ensure_ascii=False).replace(', "about": ', ',\n  "about": ')
    out["server/site/pages.json"] = "[\n" + ",\n".join(one(x) for x in keep + new) + "\n]\n"
    gone = {x[k] for x in old if mine(x) for k in ("title", "about", "short")} - {x[k] for x in keep for k in ("title", "about", "short")}
    for c in ("ja", "ko"):
        f = SITE / "lang" / f"{c}.json"
        d = {k: v for k, v in json.loads(f.read_text(encoding="utf-8")).items() if k not in gone}
        for a, b in [(INDEX["en"], INDEX[c])] + [(tri("en", p), tri(c, p)) for p in order]:
            for x, y in zip(a, b):
                assert d.get(x, y) == y, (c, x, y, d.get(x))
                d[x] = y
        out[f"server/site/lang/{c}.json"] = json.dumps(d, ensure_ascii=False, indent=1) + "\n"
    return out


def main():
    made, bad = build(), []
    have = {str(f.relative_to(ROOT)).replace("\\", "/") for f in (SITE / "pages" / "threats").rglob("*.html")}
    for path in sorted(have - set(made)):
        bad.append(path + " (left over)")
        if "--check" not in sys.argv:
            (ROOT / path).unlink()
    for path, text in made.items():
        f = ROOT / path
        if not f.exists() or f.read_text(encoding="utf-8") != text:
            bad.append(path)
            if "--check" not in sys.argv:
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_text(text, encoding="utf-8", newline="\n")
    print(f"{len(made)} files, {len(bad)} {'differ' if '--check' in sys.argv else 'written'}")
    if "--check" in sys.argv:
        print("\n".join("  " + b for b in bad))
        sys.exit(bool(bad))


if __name__ == "__main__":
    main()
