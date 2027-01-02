"""The personal setup link an admin sends to one member of staff ("案内").

    admin: a name (+ a mail address) -> a link https://<console>/setup/<token>
    staff: opens it on the PC, takes the installer, runs setup. No code is typed.

The token is the registration credential for ONE PC, and it reaches setup without anybody
typing it. The signed files are never touched, so their signatures hold:

    one exe   the link hands out the same signed file to everybody, under a name that ends
              in the token (Installer.personal_name); sheepdog-setup.exe reads its own name
    zip       the ordinary release plus one small file, enroll.txt, holding the token

Only the token's hash is stored (as with a typed registration code), which is why the
message can be shown to the admin only once.
"""
import datetime as dt
import io
import re
import zipfile
from urllib.parse import quote

from .i18n import tr
from .config import settings
from .installer import Installer
from .models import EnrollmentToken, Tenant, User, utcnow
from .plain import one_line
from .security import sha256_hex

CODE_FILE = "enroll.txt"


def find(db, raw: str) -> EnrollmentToken | None:
    """The link's row, whatever its state; None when the token is not one of ours."""
    if not 20 <= len(raw) <= 64 or not raw.isalnum():
        return None
    tok = db.query(EnrollmentToken).filter(EnrollmentToken.token_hash == sha256_hex(raw)).first()
    return tok if tok and tok.max_uses == 1 and tok.invitee_name else None


def state(tok: EnrollmentToken, now: dt.datetime | None = None) -> str:
    """open | used | revoked | expired"""
    if tok.uses >= tok.max_uses > 0:
        return "used"
    if tok.revoked:
        return "revoked"
    if tok.expires_at < (now or utcnow()):
        return "expired"
    return "open"


def sender_name(user: User) -> str:
    return one_line(user.name, 80) or user.email


# What an administrator typed (the organization's name, a person's name) goes into mail that
# this server sends to an address the administrator chose. It must not be able to carry a
# link, an address or a host name of its own: the only link in that mail is ours.
_LINKISH = re.compile(r"[/\\:@]|(?<=[0-9A-Za-z])\.(?=[0-9A-Za-z])")


def names_a_link(text: str) -> bool:
    return bool(_LINKISH.search(text or ""))


def mail_name(text: str, limit: int) -> str:
    """`text` for a mail this server sends: one line, nothing a mail program would make clickable."""
    return one_line(_LINKISH.sub(" ", text or ""), limit)


def _until(tok: EnrollmentToken) -> str:
    local = tok.expires_at + dt.timedelta(minutes=settings.tz_offset_min)
    return tr("{month}/{day}", month=local.month, day=local.day)


def compose(tenant: Tenant, sender: User, tok: EnrollmentToken, link: str,
            inst: Installer | None = None) -> tuple[str, str]:
    """Subject and body of the mail to the member of staff. Plain words only: the reader
    has never heard of this software. The steps follow the installer on offer now."""
    # the sender by name; one who has set none is "the person in charge" (an address is not
    # written into the body: nobody has checked that it is theirs)
    who = mail_name(sender.name, 80) or tr("your administrator")
    # SmartScreen comes first, and only for a file that few PCs have run yet (an EV
    # signature no longer skips it); then the UAC question.
    uac = [tr("   If a blue screen says “Windows protected your PC”, press “More info”,"),
           tr("   check that the publisher is PAPS, N.P.O., and press “Run anyway”."),
           tr("   When asked “Do you want to allow this app to make changes to your device?”,"),
           tr("   check that the verified publisher is PAPS, N.P.O. and press “Yes”.")]
    if inst is not None and inst.one_file:
        steps = [tr("2. Press “Get the installer” and open the file you get."),
                 tr("   Do not rename the file; open it as it is."),
                 *uac,
                 tr("3. Read the license agreement and what is to be confirmed in the window, tick them, and go on."),
                 tr("4. When it says “Registered”, you are done. There is no code to enter.")]
    else:
        steps = [tr("2. Press “Get the installer”. Right-click the zip you get and choose “Extract All”."),
                 tr("3. Open setup in the extracted folder."),
                 *uac,
                 tr("4. Read the license agreement and what is to be confirmed in the window, tick them, and go on."),
                 tr("5. When it says “Registered”, you are done. There is no code to enter.")]
    org, person = mail_name(tenant.name, 60), mail_name(tok.invitee_name, 40)
    subject = tr("[{org}] Please set up the PC monitoring software “sheepdog”", org=org)
    body = "\n".join([
        tr("Dear {person},", person=person),
        "",
        tr("This is {who} of “{org}”.", org=org, who=who),
        tr("Please install the monitoring software “sheepdog” on your PC. It takes about 5 minutes."),
        "",
        tr("== Steps =="),
        tr("1. On the PC where sheepdog is to be installed, open this link."),
        f"   {link}",
        *steps,
        "",
        tr("== Please note =="),
        tr("- This link is for one PC, {person}'s. Do not forward it to anyone else.", person=person),
        tr("- The link can be used until {until}.", until=_until(tok)),
        tr("- If this email came from an organization you do not recognize, do not open the link; discard the email."),
        "",
        tr("== About sheepdog =="),
        tr("It is software that finds suspicious activity on a PC and tells the organization's administrator."),
        tr("It collects app starts and their commands, parts of suspicious scripts, addresses connected to, changes to important settings, and when an app used the camera or the microphone or captured the screen."),
        tr("It does not collect the contents of documents or emails, the screen, or what you type."),
        "",
        tr("If anything is unclear, please ask {who}.", who=who),
    ])
    return subject, body


def mailto(tenant: Tenant, sender: User, tok: EnrollmentToken, link: str) -> str:
    """A mailto: address that opens the admin's own mail program with a short version of the
    message (mail programs cut long mailto addresses, and Japanese triples in size there)."""
    subject = tr("[{name}] Please set up the monitoring software “sheepdog”", name=tenant.name)
    body = "\r\n".join([
        tr("{inviteename}", inviteename=tok.invitee_name),
        "",
        tr("Please install the monitoring software “sheepdog” on your PC (about 5 minutes)."),
        tr("Open this link on the PC where it is to be installed and follow the steps on the page. There is no code to enter."),
        link,
        "",
        tr("This link is for one PC and can be used until {until}. Do not forward it to anyone else.", until=_until(tok)),
        sender_name(sender),
    ])
    return f"mailto:{quote(tok.invitee_email)}?subject={quote(subject)}&body={quote(body)}"


def build_zip(inst: Installer, raw: str) -> bytes:
    """The release zip with enroll.txt added beside sheepdogw.exe. Every other entry is
    carried over byte for byte (name, time, content), so the signed files stay as signed."""
    out = io.BytesIO()
    with zipfile.ZipFile(inst.path) as src, zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as dst:
        folder = None
        for info in src.infolist():
            base = info.filename.rsplit("/", 1)[-1].lower()
            if base == CODE_FILE:
                continue            # never pass on a code that somebody left in the release
            if base == "sheepdogw.exe" and folder is None:
                folder = info.filename[: len(info.filename) - len("sheepdogw.exe")]
            dst.writestr(info, src.read(info), compress_type=info.compress_type)
        if folder is None:
            raise ValueError(f"{inst.name} holds no sheepdogw.exe")
        dst.writestr(folder + CODE_FILE, raw + "\r\n")
    return out.getvalue()
