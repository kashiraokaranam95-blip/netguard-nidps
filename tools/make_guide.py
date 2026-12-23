"""Builds docs/NetGuard_Capture_Decoding_Detection_Guide.pdf from the repository's own source.

Every code listing and line number is read from the files at build time, so the guide always
matches the code it describes. Rebuild it after changing capture, decoding or detection code:

    pip install reportlab          # only needed for this tool (uses the DejaVu fonts of Linux)
    python tools/make_guide.py . docs/NetGuard_Capture_Decoding_Detection_Guide.pdf
"""

import ast
import sys
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    CondPageBreak,
    KeepTogether,
    PageBreak,
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.platypus.tableofcontents import TableOfContents

REPO = Path(sys.argv[1])
OUT = Path(sys.argv[2])
sys.path.insert(0, str(REPO))
from netguard.config import load_config  # noqa: E402
from netguard.detect.rules.dns_tunnel import shannon_entropy  # noqa: E402

CFG = load_config(REPO / "config.yaml")

# ---------------------------------------------------------------- fonts and styles
FD = "/usr/share/fonts/truetype/dejavu/"
pdfmetrics.registerFont(TTFont("Sans", FD + "DejaVuSans.ttf"))
pdfmetrics.registerFont(TTFont("Sans-Bold", FD + "DejaVuSans-Bold.ttf"))
pdfmetrics.registerFont(TTFont("Sans-Italic", FD + "DejaVuSans-Oblique.ttf"))
pdfmetrics.registerFont(TTFont("Mono", FD + "DejaVuSansMono.ttf"))
pdfmetrics.registerFont(TTFont("Mono-Bold", FD + "DejaVuSansMono-Bold.ttf"))
pdfmetrics.registerFontFamily("Sans", normal="Sans", bold="Sans-Bold", italic="Sans-Italic", boldItalic="Sans-Bold")
pdfmetrics.registerFontFamily("Mono", normal="Mono", bold="Mono-Bold", italic="Mono", boldItalic="Mono-Bold")

INK = colors.HexColor("#1f2933")
MUTED = colors.HexColor("#52606d")
ACCENT = colors.HexColor("#0b6e79")
RULE = colors.HexColor("#d9e2ec")
CODEBG = colors.HexColor("#f5f7fa")
HEADBG = colors.HexColor("#e6f0f1")

body = ParagraphStyle("body", fontName="Sans", fontSize=9.6, leading=14, textColor=INK, spaceAfter=5)
small = ParagraphStyle("small", parent=body, fontSize=8.4, leading=11.5, spaceAfter=0)
cell = ParagraphStyle("cell", parent=body, fontSize=8.4, leading=11.2, spaceAfter=0)
cellb = ParagraphStyle("cellb", parent=cell, fontName="Sans-Bold")
bullet = ParagraphStyle("bullet", parent=body, leftIndent=12, bulletIndent=2, spaceAfter=2.5)
h1 = ParagraphStyle("h1", fontName="Sans-Bold", fontSize=17, leading=22, textColor=ACCENT, spaceBefore=4, spaceAfter=10)
h2 = ParagraphStyle("h2", fontName="Sans-Bold", fontSize=12.5, leading=17, textColor=INK, spaceBefore=12, spaceAfter=5)
h3 = ParagraphStyle("h3", fontName="Sans-Bold", fontSize=10.4, leading=14, textColor=ACCENT, spaceBefore=9, spaceAfter=3)
where = ParagraphStyle("where", parent=small, textColor=MUTED, fontName="Sans-Italic", spaceAfter=3)
code = ParagraphStyle("code", fontName="Mono", fontSize=7.1, leading=9.0, textColor=INK, backColor=CODEBG,
                      borderPadding=(5, 5, 5, 5), leftIndent=5, rightIndent=5, spaceBefore=4, spaceAfter=9)
qstyle = ParagraphStyle("q", parent=body, fontName="Sans-Bold", spaceBefore=6, spaceAfter=1.5)
astyle = ParagraphStyle("a", parent=body, leftIndent=10)
toc1 = ParagraphStyle("toc1", fontName="Sans-Bold", fontSize=10, leading=15, leftIndent=0)
toc2 = ParagraphStyle("toc2", fontName="Sans", fontSize=9, leading=12.5, leftIndent=14, textColor=MUTED)

story: list = []


def c(text) -> str:
    """Inline code."""
    return f'<font face="Mono" size="8.6" color="#0b4f57">{escape(str(text))}</font>'


def P(text, style=body):
    story.append(Paragraph(text, style))


def B(*items):
    for it in items:
        story.append(Paragraph(it, bullet, bulletText="•"))


class Heading(Paragraph):
    def __init__(self, text, style, level):
        super().__init__(text, style)
        self.toc_level = level
        self.plain = text


def H1(text):
    story.append(PageBreak())
    story.append(Heading(text, h1, 0))


def H2(text):
    story.append(CondPageBreak(95 * mm))
    story.append(Heading(text, h2, 1))


def H3(text):
    story.append(CondPageBreak(35 * mm))
    story.append(Paragraph(text, h3))


def table(rows, widths, header=True, add=True):
    data = [[Paragraph(x if isinstance(x, str) else str(x), cellb if (header and i == 0) else cell)
             for x in r] for i, r in enumerate(rows)]
    t = Table(data, colWidths=[w * mm for w in widths], repeatRows=1 if header else 0)
    st = [("GRID", (0, 0), (-1, -1), 0.4, RULE), ("VALIGN", (0, 0), (-1, -1), "TOP"),
          ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
          ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
    if header:
        st.append(("BACKGROUND", (0, 0), (-1, 0), HEADBG))
    t.setStyle(TableStyle(st))
    if add:
        story.append(t)
        story.append(Spacer(1, 7))
    return t


def pre(text):
    story.append(Preformatted(text, code, maxLineLength=118, newLineChars="  "))


# ---------------------------------------------------------------- source lookup
SRC: dict[str, list[str]] = {}
NODES: dict[str, dict[str, ast.AST]] = {}


def _load(rel):
    if rel not in SRC:
        text = (REPO / rel).read_text()
        SRC[rel] = text.splitlines()
        found = {}
        tree = ast.parse(text) if rel.endswith(".py") else ast.Module(body=[], type_ignores=[])
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                found[node.name] = node
                if isinstance(node, ast.ClassDef):
                    for sub in node.body:
                        if isinstance(sub, ast.FunctionDef):
                            found[f"{node.name}.{sub.name}"] = sub
        NODES[rel] = found


def span(rel, name):
    _load(rel)
    n = NODES[rel][name]
    start = n.decorator_list[0].lineno if getattr(n, "decorator_list", None) else n.lineno
    return start, n.end_lineno


def loc(rel, name):
    a, b = span(rel, name)
    return f"{rel}, lines {a}–{b}"


def lines(rel):
    _load(rel)
    return len(SRC[rel])


def listing(rel, name, title=None):
    """Show a function's real source with line numbers, under a 'where' caption."""
    a, b = span(rel, name)
    src = SRC[rel][a - 1:b]
    width = len(str(b))
    text = "\n".join(f"{i:>{width}}  {s}" for i, s in zip(range(a, b + 1), src, strict=True))
    cap = Paragraph(f"{escape(title or name)}  —  {c(rel)}  lines {a}–{b}", where)
    story.append(KeepTogether([cap, Preformatted(text, code, maxLineLength=118, newLineChars="  ")])
                 if b - a < 45 else cap)
    if b - a >= 45:
        story.append(Preformatted(text, code, maxLineLength=118, newLineChars="  "))


def snippet(rel, start_text, n_lines, title):
    _load(rel)
    src = SRC[rel]
    i = next(k for k, s in enumerate(src) if start_text in s)
    text = "\n".join(f"{k + 1:>3}  {src[k]}" for k in range(i, min(i + n_lines, len(src))))
    story.append(Paragraph(f"{escape(title)}  —  {c(rel)}  lines {i + 1}–{i + n_lines}", where))
    pre(text)


def p(rule, key):
    return CFG.rule(rule).get(key)



SNIF = "netguard/capture/sniffer.py"
DEC = "netguard/capture/decoder.py"
MOD = "netguard/models.py"
ENG = "netguard/detect/engine.py"
WIN = "netguard/detect/window.py"
BASE = "netguard/detect/rules/base.py"
CONF = "netguard/config.py"
RT = "netguard/runtime.py"
MAIN = "netguard/__main__.py"
R = "netguard/detect/rules/"

SIMPLEBG = colors.HexColor("#eef7f2")
SIMPLELINE = colors.HexColor("#2f8f5b")
SAYBG = colors.HexColor("#fdf6e3")
SAYLINE = colors.HexColor("#c08a00")
callout = ParagraphStyle("callout", parent=body, fontSize=9.3, leading=13.2, spaceAfter=0)


def box(text, label, bg, line):
    t = Table([[Paragraph(f"<b>{label}</b> {text}", callout)]], colWidths=[174 * mm])
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), bg), ("LINEBEFORE", (0, 0), (0, -1), 2.5, line),
                           ("LEFTPADDING", (0, 0), (-1, -1), 7), ("RIGHTPADDING", (0, 0), (-1, -1), 7),
                           ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
    story.append(t)
    story.append(Spacer(1, 6))


def simple(text):
    box(text, "In simple words:", SIMPLEBG, SIMPLELINE)


def say(text):
    box(text, "Say it in 30 seconds:", SAYBG, SAYLINE)


def func(rel, name, simple_text, steps=(), why=None, title=None):
    """One function: title, plain-language summary, the real code, the steps, the reason."""
    H3(title or (name.split(".")[-1] + "()" if not name[0].isupper() or "." in name else name))
    simple(simple_text)
    listing(rel, name)
    if steps:
        P("<b>Step by step:</b>")
        B(*steps)
    if why:
        P(f"<b>Why it is built this way:</b> {why}")


# ---------------------------------------------------------------- run the real code for examples
from scapy.layers.inet import IP, TCP  # noqa: E402
from scapy.layers.l2 import Ether  # noqa: E402

from netguard.capture.decoder import decode  # noqa: E402
from netguard.detect.rules.arp_spoof import ArpSpoofRule  # noqa: E402
from netguard.detect.rules.bruteforce import FtpBruteForceRule, SshBruteForceRule  # noqa: E402
from netguard.detect.rules.dns_tunnel import DnsTunnelRule  # noqa: E402
from netguard.detect.rules.icmp import IcmpFloodRule, PingSweepRule  # noqa: E402
from netguard.detect.rules.portscan import PortScanRule  # noqa: E402
from netguard.detect.rules.synflood import SynFloodRule  # noqa: E402
from netguard.detect.rules.web_attack import WebAttackRule, normalise  # noqa: E402
from netguard.models import PacketSummary  # noqa: E402

ATT, WEB, ATT_MAC = "198.51.100.50", "172.16.0.66", "02:42:c6:33:64:32"


def mk(**kw):
    base = dict(ts=1000.0, length=60, proto="TCP", src_ip=ATT, dst_ip=WEB, src_mac=ATT_MAC,
                dst_mac="02:42:ac:10:00:42", sport=40000, dport=80, tcp_flags="S")
    base.update(kw)
    return PacketSummary(**base)


def first_alert(rule, packets, want=None):
    for i, pk in enumerate(packets, 1):
        for a in rule.process(pk):
            if want is None or want(a):
                return i, a
    raise SystemExit(f"example for {rule.rule_id} produced no alert")


def example(caption, n, a, setup):
    """Show an alert produced by running the real rule on made-up packets."""
    who = a.src_ip or a.src_mac or "no single attacker (spoofed sources)"
    t = table([
        ["Input", setup],
        ["Alert after packet", f"#{n}"],
        ["attack / severity", f"{escape(a.attack)} / {a.severity.value}"],
        ["attacker → target", f"{escape(str(who))} → {escape(str(a.dst_ip))}"],
        ["block_key", c(a.block_key) if a.block_key else "None (alert only, nobody is blocked)"],
        ["evidence", escape(a.evidence)],
    ], [38, 136], header=False, add=False)
    cap = Paragraph(f"<b>{escape(caption)}</b> (produced by running the real rule while this PDF was built)", body)
    story.append(KeepTogether([cap, t, Spacer(1, 7)]))


# ================================================================== title page
story.append(Spacer(1, 45 * mm))
story.append(Paragraph("NetGuard", ParagraphStyle("t0", fontName="Sans-Bold", fontSize=34, leading=40,
                                                  textColor=ACCENT, alignment=TA_CENTER)))
story.append(Spacer(1, 6))
story.append(Paragraph("Packet Capture, Decoding and Detection Rules", ParagraphStyle(
    "t1", fontName="Sans-Bold", fontSize=17, leading=22, textColor=INK, alignment=TA_CENTER)))
story.append(Spacer(1, 4))
story.append(Paragraph("A study guide in simple words: what every function does, where it is in the code, and why",
                       ParagraphStyle("t2", fontName="Sans", fontSize=11, leading=15, textColor=MUTED,
                                      alignment=TA_CENTER)))
story.append(Spacer(1, 25 * mm))
story.append(Paragraph(
    "CS2006 Computer Networks Lab · Group 7 · Network Intrusion Detection &amp; Prevention System<br/><br/>"
    "Every code listing, line number, threshold and example alert in this guide is taken from the real code "
    "when the PDF is built (tools/make_guide.py), so it always matches the repository.",
    ParagraphStyle("t3", parent=small, alignment=TA_CENTER, textColor=MUTED)))

story.append(PageBreak())
story.append(Paragraph("How to use this guide", h1))
P("Read it in this order. Each part builds on the one before.")
table([
    ["Part", "What you learn", "Why you need it"],
    ["1. Networking basics", "Layers, packets, TCP handshake, ARP, ICMP, DNS, IDS vs IPS, what NetGuard can see.",
     "Every rule is based on one of these ideas. Most viva questions start here."],
    ["2. Big picture", "The pipeline capture → decode → detect, the files, the threads.", "To explain the system in one minute."],
    ["3. Data shapes", "PacketSummary and Alert: what passes between stages.", "Every function reads or writes these."],
    ["4. Capture", "How packets are received from the network card.", "“How do you get the packets?”"],
    ["5. Decoding", "How a packet's headers become plain fields.", "“How do you read a packet?”"],
    ["6. Detection framework", "Engine, cooldown, sliding windows, rule base class, config.", "“How does a rule decide?”"],
    ["7. The 9 rules", "Each rule: idea, condition, code, real example alert, false alarms, limits.", "“How do you detect X?”"],
    ["8–9. Robustness, tests", "Edge cases and how they are handled and tested.", "“What if…?” questions."],
    ["10. Questions and answers", "Over 45 likely questions with short answers.", "Practice."],
    ["11. Cheat sheet, index, glossary", "All thresholds, every function with its line numbers, all terms.", "Quick look-up before the viva."],
], [36, 82, 56])
P("Two kinds of boxes help you:")
simple("a short explanation without jargon. If you remember only one thing about a function, remember this.")
say("a ready answer you can give if someone asks you to explain a rule.")
story.append(PageBreak())
story.append(Paragraph("Contents", h1))
toc = TableOfContents()
toc.levelStyles = [toc1, toc2]
story.append(toc)

# ================================================================== 1. basics
H1("1. Networking basics you need")
H2("1.1 Layers: how a message travels")
simple("sending data over a network is like sending a letter inside several envelopes. Each envelope "
       "(header) has its own address, written for a different part of the journey.")
table([
    ["Layer", "Name", "Address used", "Envelope analogy", "Protocols NetGuard reads"],
    ["L2", "Data link", "MAC address (aa:bb:cc:dd:ee:ff), fixed in the network card", "Which house on this street", "Ethernet, ARP"],
    ["L3", "Network", "IP address (192.168.1.13)", "Which city and street, can cross many routers", "IPv4, ICMP"],
    ["L4", "Transport", "Port number (80 = web, 22 = SSH, 53 = DNS)", "Which person in the house", "TCP, UDP"],
    ["L7", "Application", "Names, commands, text", "The letter itself", "HTTP, FTP, DNS"],
], [14, 20, 50, 46, 44])
P("A <b>packet</b> (or frame at L2) is one unit of data with these headers in front of the <b>payload</b> "
  "(the actual data). A web request looks like this:")
pre("""  ┌──────────────────┬───────────────────┬──────────────────────┬─────────────────────────────┐
  │ Ethernet header  │ IP header         │ TCP header           │ payload (HTTP text)         │
  │ src MAC, dst MAC │ src IP, dst IP,   │ src port, dst port,  │ GET /index.html HTTP/1.1    │
  │                  │ TTL, protocol=6   │ flags (S, A, ...)    │ Host: 172.16.0.66 ...       │
  └──────────────────┴───────────────────┴──────────────────────┴─────────────────────────────┘
        L2                  L3                    L4                        L7""")
P("NetGuard's decoder opens these envelopes one by one and copies the useful fields out (Part 5).")

H2("1.2 TCP: the three-way handshake and flags")
simple("before two computers exchange data over TCP they shake hands in three steps. Many attacks abuse "
       "this handshake, so the TCP <b>flags</b> (on/off switches in the TCP header) are the most important "
       "fields for detection.")
pre("""   client                                   server
     │ ── SYN ─────────────────────────────►  │   1. "I want to connect"         flags = S
     │ ◄──────────────────────── SYN-ACK ──── │   2. "OK, I reserved memory"     flags = SA
     │ ── ACK ─────────────────────────────►  │   3. "Confirmed, let's talk"     flags = A
     │ ── data (PSH+ACK) ──────────────────►  │                                  flags = PA
   Closed port:  SYN ──►   ◄── RST-ACK (RA) "nobody here"
   SYN flood:    SYN, SYN, SYN ... and never step 3 → server memory fills up
   Port scan:    one SYN to each of many ports → the replies tell which ports are open""")
table([
    ["Letter", "Flag", "Meaning in simple words", "Where it matters"],
    ["S", "SYN", "Let's start a connection", "port scan, SYN flood, SSH brute force"],
    ["A", "ACK", "I received your data", "handshake step 3 (bare A), SYN-ACK (SA)"],
    ["F", "FIN", "I'm done sending", "FIN scan, XMAS scan"],
    ["R", "RST", "Stop, reset this connection", "reply from a closed port"],
    ["P", "PSH", "Pass this data on now", "normal data (PA)"],
    ["U", "URG", "Urgent data inside", "XMAS scan (FIN+PSH+URG = FPU)"],
    ["E, C", "ECE, CWR", "Congestion signals (ECN); do not change what the packet is", "ignored by the rules"],
], [14, 20, 70, 70])
P("Scapy writes the flags as letters in the fixed order F S R P A U E C, so a SYN-ACK is always "
  "“SA”, FIN+PSH+URG is always “FPU”, and a packet with no flags is the empty string “”.")

H2("1.3 The other protocols NetGuard watches")
table([
    ["Protocol", "What it does (simple)", "Normal behaviour", "How it is attacked"],
    ["ARP (L2)", "Finds the MAC address for an IP on the same network: “who has 192.168.1.1?” → “192.168.1.1 is at f8:95:…”.",
     "Each IP is always at the same MAC.", "Spoofing: attacker says “the router is at <i>my</i> MAC”; traffic then flows through the attacker (man in the middle)."],
    ["ICMP (L3)", "Control messages. Echo request (type 8) = ping “are you there?”, echo reply (type 0) = “yes”.",
     "About one ping per second, to one host.", "Flood: thousands of pings per second. Sweep: pinging every address to map the network."],
    ["DNS (L7, UDP 53)", "Turns names (www.example.com) into IP addresses.", "Short, word-like names.",
     "Tunnelling: malware hides stolen data inside long, random-looking names."],
    ["HTTP (L7, TCP 80)", "Web pages, as readable text.", "GET /page?id=5", "SQL injection, XSS, path traversal in the URL or form."],
    ["FTP (L7, TCP 21)", "File transfer with a plain-text login.", "A few logins.", "Brute force: thousands of password guesses; server replies “530 Login incorrect”."],
    ["SSH (TCP 22)", "Encrypted remote login.", "A few connections.", "Brute force: many guesses, many new connections."],
], [24, 52, 34, 64])

H2("1.4 IDS, IPS and the two ways to detect")
B("<b>IDS</b> (Intrusion Detection System): watches traffic and raises alerts. <b>IPS</b> (Prevention): also "
  "blocks the attacker. NetGuard does both: it detects, then blocks with iptables once a risk score reaches "
  f"{CFG.block_threshold}.",
  "<b>NIDS</b> (Network IDS) watches packets on the network, unlike a host IDS that watches one computer's "
  "files and logs. NetGuard is a NIDS/NIPS.",
  "<b>Signature detection</b>: look for a known fingerprint, like antivirus. Used by the web-attack rule "
  "(e.g. the text “' OR 1=1”). Precise, but only finds attacks someone wrote a pattern for.",
  "<b>Threshold (behaviour) detection</b>: count something over time and compare with a limit, e.g. “more "
  "than 15 ports in 5 seconds”. Used by port scan, SYN flood, ICMP flood, ping sweep, brute force. Finds "
  "new tools too, but the limit must be tuned.",
  "<b>State / consistency checks</b>: remember what is normal and flag contradictions. The ARP rule "
  "remembers which MAC owns each IP. The DNS rule measures how random a name looks (entropy).",
  "<b>False positive</b> = an alert on normal traffic (a false alarm). <b>False negative</b> = a real attack "
  "that is missed. Every threshold is a trade-off between the two.")

H2("1.5 What NetGuard can actually see")
simple("a program can only analyse packets that reach its network card. Where NetGuard runs decides what it sees.")
table([
    ["Where NetGuard runs", "What it sees"],
    ["Docker lab (the demo)", "Everything between the lab containers: the host is their router, and NetGuard listens on all three lab bridges."],
    ["Your laptop on Wi-Fi (local mode)", "Your own traffic, plus broadcasts and multicast from others (ARP, mDNS, DHCP). "
     "Not other people's private traffic: Wi-Fi encrypts it per device, and normal promiscuous mode does not capture it."],
    ["A PC on a switched wired LAN", "Its own traffic plus broadcasts. A switch sends each frame only to the port of its "
     "receiver. To see everyone, connect to a SPAN/mirror port (the Packet Tracer SWCore_optional_span config shows this)."],
], [48, 126])
P("This is why ARP spoofing (which uses broadcast-like ARP traffic) can be detected on a home network, "
  "while a port scan between two <i>other</i> computers cannot be seen from your laptop.")

H2("1.6 Glossary")
GLOSS = [
    ("Packet / frame", "One unit of data on the network. “Frame” is used at L2 (Ethernet)."),
    ("Header / payload", "Header = addressing and control fields; payload = the data carried."),
    ("Promiscuous mode", "Network-card mode that passes up every frame the card receives, not only frames addressed to it."),
    ("Root / sudo", "Administrator rights. Linux requires them to open a raw capture on a network card."),
    ("BPF filter", "Berkeley Packet Filter: a tiny program in the kernel that drops unwanted packets before they reach Python. NetGuard uses “ip or arp”."),
    ("pcap", "File format for saved captures (Wireshark, tcpdump). NetGuard can replay pcaps through its rules."),
    ("Scapy", "Python library that captures, builds and decodes packets."),
    ("Thread", "A separate line of execution inside one program; several threads run at the same time."),
    ("Queue", "A waiting line: one thread puts items in, another takes them out, in order."),
    ("deque", "Python “double-ended queue”: fast to add on the right and remove on the left."),
    ("Sliding window", "“The last N seconds”, moving forward with time."),
    ("Threshold", "The limit that turns a count into an alert, set in config.yaml."),
    ("Cooldown", "Minimum time between two identical alerts (1 s)."),
    ("Risk score", "0–100 danger score per attacker; alerts add points, time removes them; at 70 the attacker is blocked."),
    ("Entropy", "How random a piece of text is, in bits per character."),
    ("ECN", "Explicit Congestion Notification: two TCP flags (E, C) that signal congestion; ignored by the rules."),
    ("MITM", "Man in the middle: the attacker secretly sits between two parties and relays their traffic."),
    ("Static binding", "An IP → MAC pair that NetGuard treats as fixed and never relearns (e.g. the router)."),
    ("Whitelist", "Addresses that are never blocked, whatever their score."),
    ("False positive / negative", "False alarm on normal traffic / a real attack that was missed."),
]
table([["Term", "Meaning"]] + [[f"<b>{escape(t)}</b>", escape(m)] for t, m in GLOSS], [36, 138])

# ================================================================== 2. big picture
H1("2. The big picture")
simple("NetGuard is a security guard for the network. It <b>listens</b> to every packet (capture), "
       "<b>reads</b> the important fields (decoding), <b>checks</b> them against 9 rules (detection), and if "
       "something is wrong it raises an alert, adds risk points to the attacker and, at 70 points, blocks them.")
pre("""  network card ──► 1. CAPTURE ──► 2. DECODE ──► 3. DETECT ──► Alert ──► risk score ──► block + dashboard
                    sniffer.py      decoder.py     engine.py
                                                   + 9 rules in rules/*.py
  what passes:      Scapy packet    PacketSummary  Alert""")
say("NetGuard captures packets with Scapy, turns each one into a small PacketSummary with only the fields we "
    "need, and gives it to nine rules. Most rules count events in a sliding time window and alert when a "
    "threshold from config.yaml is crossed; the web rule matches attack signatures; the ARP rule checks "
    "IP-to-MAC consistency. Alerts add risk points to the attacker, and at 70 points the attacker is blocked "
    "with iptables.")
H2("2.1 Files and what each one does")
table([
    ["File", "Lines", "Job"],
    [c(SNIF), lines(SNIF), "Opens the network card, receives every packet, hands it to a worker thread through a queue."],
    [c(DEC), lines(DEC), "Reads each header (Ethernet, ARP, IP, TCP, UDP, ICMP, DNS) into a PacketSummary."],
    [c(MOD), lines(MOD), "The shared data shapes: PacketSummary (one packet), Alert (one detection), Severity."],
    [c(ENG), lines(ENG), "Runs every enabled rule on every packet; applies the alert cooldown."],
    [c(WIN), lines(WIN), "Sliding-window counters: “how many” / “how many different” in the last N seconds."],
    [c(BASE), lines(BASE), "Base class of all rules and the alert() helper."],
    [c(R) + "<br/>(7 files)", "", "One file per attack family: portscan, synflood, icmp, arp_spoof, bruteforce, web_attack, dns_tunnel."],
    [c(RT), lines(RT), "Glue: handle_raw() calls decode, handle_packet() calls the engine and the responder."],
    [c(MAIN), lines(MAIN), "Command line: chooses interfaces and starts capture (run) or reads a pcap (replay)."],
    [c("config.yaml"), lines("config.yaml"), "Every threshold of every rule. Change a number here and detection changes; no code change."],
], [62, 12, 100])

H2("2.2 One packet, start to finish")
P("Follow one TCP SYN from the attacker 198.51.100.50 to the web server 172.16.0.66, port 80:")
table([
    ["#", "What happens", "Where in the code"],
    ["1", "The network card receives the frame; the kernel's BPF filter lets it through (it is IPv4).", "filter set in " + c("Sniffer.start")],
    ["2", "Scapy's capture thread calls _enqueue(): count it, put it on the queue. Nothing else.", loc(SNIF, "Sniffer._enqueue")],
    ["3", "The detector thread takes it off the queue and calls handle_raw().", loc(SNIF, "Sniffer._work")],
    ["4", "decode() reads Ethernet → IP → TCP into a PacketSummary: TCP, 198.51.100.50 → 172.16.0.66:80, flags “S”.", loc(DEC, "decode")],
    ["5", "handle_packet() skips a duplicate copy from a second interface, counts traffic, calls the engine.", loc(RT, "NetGuard.handle_packet")],
    ["6", "The engine gives the packet to all 9 rules. The port-scan rule notes “port 80 of this host”; the SYN-flood rule counts one SYN. No limit crossed, no alert.", loc(ENG, "DetectionEngine.process")],
    ["7", f"When the {p('portscan', 'distinct_ports') + 1}th different port arrives within {p('portscan', 'window_s')} s, the port-scan rule returns an Alert.", loc(R + "portscan.py", "PortScanRule.process")],
    ["8", "The engine's cooldown lets it through; the responder adds 40 points; at 70 the attacker is blocked.", c("netguard/respond/responder.py")],
], [7, 105, 62])

H2("2.3 The threads")
simple("a thread is a worker inside the program. NetGuard has several workers so that slow work never stops "
       "packets from being received.")
table([
    ["Thread", "Code", "Job"],
    ["Scapy capture", c("AsyncSniffer") + " (started in " + c("Sniffer.start") + ")", "Receives packets from the kernel and calls _enqueue(). Only counts and queues."],
    ["detector", c("Sniffer._work"), "Takes packets off the queue: decode → detect → respond. All the slow work."],
    ["ticker", c("NetGuard._tick_loop"), "Every second: traffic totals, auto-unblock timer, capture-health check, dashboard update."],
    ["database writer", c("DbWriter._run"), "Saves alerts in batches every 0.5 s, so the database never slows detection."],
    ["web server", "uvicorn (FastAPI)", "Dashboard and API."],
], [28, 56, 90])
P("<b>Why a queue between capture and detection?</b> In a flood thousands of packets arrive per second. If "
  "the capture thread had to wait for the rules on each packet, the kernel's buffer would overflow and "
  f"packets would be lost. With the queue, capture only does a tiny job per packet. If the queue "
  f"({CFG.queue_size:,} packets) ever fills, the packet is counted as <i>dropped</i> rather than making "
  "capture wait.")

# ================================================================== 3. data shapes
H1("3. The data passed between stages")
simple("the rules never look at raw Scapy packets. They look at a small, simple record called "
       "<b>PacketSummary</b>, and they produce another small record called <b>Alert</b>.")
P("Why: rules become short and easy to test (a test can create a PacketSummary by hand), and the same rules "
  "work on live capture and on saved pcap files.")
H2("3.1 PacketSummary: one decoded packet")
listing(MOD, "PacketSummary", "class PacketSummary")
table([
    ["Field", "Filled by", "Meaning, with an example"],
    [c("ts"), c("decode"), "Capture time taken from the packet (pkt.time), never the clock. So a replayed pcap gives the same alerts every time."],
    [c("length"), c("decode"), "Frame size in bytes, e.g. 60."],
    [c("proto"), "the readers", "“ARP”, “TCP”, “UDP”, “ICMP”, “IP” (IPv4 carrying something else), “OTHER”."],
    [c("iface"), c("decode"), "Interface it arrived on, e.g. ng-inet (used by the ingress check)."],
    [c("src_mac, dst_mac"), c("read_ethernet"), "Lower-case MAC addresses."],
    [c("src_ip, dst_ip"), c("read_ip, read_arp"), "IPv4 addresses. For ARP: the claimed sender IP and the asked-for IP."],
    [c("ttl"), c("read_ip"), "Time-to-live: how many more routers the packet may cross."],
    [c("sport, dport"), c("read_tcp, read_udp"), "Source and destination port, e.g. 40000 → 80."],
    [c("tcp_flags"), c("read_tcp"), "Flags exactly as on the wire: “S”, “SA”, “PA”, “FPU”, “” or “SEC”."],
    [c("flags"), "property", "tcp_flags without the ECN letters E and C. <b>The rules use this one.</b>"],
    [c("icmp_type"), c("decode"), "8 = ping request, 0 = reply, 3 = unreachable, 13 = timestamp request."],
    [c("arp_op"), c("read_arp"), "1 = request (who-has), 2 = reply (is-at)."],
    [c("arp_psrc, arp_hwsrc"), c("read_arp"), "The claim “IP arp_psrc is at MAC arp_hwsrc”."],
    [c("arp_pdst"), c("read_arp"), "The IP being asked about."],
    [c("dns_qname"), c("read_udp"), "Name asked in a DNS question, without the final dot."],
    [c("payload"), c("app_data"), "First 1024 bytes of TCP/UDP data, e.g. b\"GET /?id=1 HTTP/1.1\"."],
], [34, 32, 108])
syn = Ether(src="02:42:C6:33:64:32", dst="02:42:ac:10:00:42") / IP(src=ATT, dst=WEB, ttl=64) / TCP(sport=40000, dport=80, flags="S")
syn = Ether(bytes(syn))
syn.time = 1000.0
ds = decode(syn)
P("<b>Real example.</b> This Scapy packet was built and decoded while the PDF was made:")
pre(f"  packet:  Ether(src=02:42:C6:33:64:32) / IP(src={ATT}, dst={WEB}, ttl=64) / TCP(sport=40000, dport=80, flags=S)\n"
    f"  decode() → proto={ds.proto!r} src_mac={ds.src_mac!r} src_ip={ds.src_ip!r} dst_ip={ds.dst_ip!r}\n"
    f"             ttl={ds.ttl} sport={ds.sport} dport={ds.dport} tcp_flags={ds.tcp_flags!r} payload={ds.payload!r}\n"
    f"  describe() → {ds.describe()}")
func(MOD, "PacketSummary.flags", "the TCP flags with the two congestion letters (E and C) removed. “SEC” becomes “S”.",
     steps=["Take tcp_flags (or the empty string if there is none).", "Remove every “E” and “C”.", "Return the rest."],
     why="Some computers send their SYN as “SEC” to offer ECN. An attacker can also add E and C on purpose. "
         "If a rule checked tcp_flags == \"S\", that SYN would be missed and the attack would go unnoticed. "
         "The decoder still stores the exact flags, so it matches what Wireshark shows.", title="flags (property)")
func(MOD, "PacketSummary.describe", "turns a PacketSummary into one readable line for the terminal.",
     steps=["ARP: “ARP reply: 172.16.0.1 is at aa:bb:… (asking for …)”.",
            "Otherwise: protocol, source → destination (with ports), TCP flags or ICMP type, DNS name, size."],
     why="Used by --show-packets so you can watch capture and decoding live, and in error messages.")
H2("3.2 Alert: one detection")
listing(MOD, "Alert", "class Alert")
B(f"{c('rule_id')}: which rule fired (its config section). {c('attack')}: the name shown on the dashboard.",
  f"{c('severity')}: LOW, MEDIUM, HIGH or CRITICAL. Each adds risk points:")
snippet(MOD, "SEVERITY_POINTS", 6, "risk points per severity")
B(f"{c('block_key')}: what to block: {c('ip:198.51.100.50')}, or {c('mac:02:42:ac:10:00:14')} for ARP spoofing, or "
  f"{c('None')} = alert only (used when the source address may be fake).",
  f"{c('evidence')}: a human sentence saying exactly what was counted, e.g. “16 distinct ports … in 5 s”.",
  f"{c('risk_score')} and {c('action')} are filled later by the responder (ALERT, LOGGED or BLOCKED).")
func(MOD, "ip_key", "builds the text “ip:1.2.3.4” used as a block key.", title="ip_key() and mac_key()")
listing(MOD, "mac_key")

# ================================================================== 4. capture
H1("4. Packet capture")
simple("capture means “receive every packet from the network card”. NetGuard asks Scapy to do it, but "
       "keeps the receiving part tiny and does all analysis in a second thread.")
say("Capture uses Scapy's AsyncSniffer in promiscuous mode with the kernel filter “ip or arp”. The callback "
    "only counts the packet and puts it on a queue; a separate detector thread decodes and checks it. That "
    "way a flood never makes capture fall behind. If the queue fills, packets are counted as dropped. It "
    "needs root. If the interface is wrong or disappears, NetGuard reports it instead of running blind.")
H2("4.1 Choosing which network card to watch")
func(MAIN, "choose_interfaces", "decides which network card(s) to listen on.",
     steps=["If you gave -i NAME: use exactly those. An unknown name stops the program and lists the real names.",
            "If the three Docker lab bridges exist (ng-inet, ng-dmz, ng-office): the lab is running, so use all three.",
            "Otherwise “local mode”: use this computer's default card (the one with the default route, e.g. wlp0s20f3)."],
     why="The same command works in the lab demo and on any laptop, without editing config.yaml.")
func(SNIF, "default_interface", "asks Scapy which network card the computer uses to reach the internet.")
func(SNIF, "available_interfaces", "lists the names of all network cards on this computer.")
func(MAIN, "gateway_bindings", "reads this computer's own IP and MAC on each watched card.",
     steps=["For each interface ask Scapy for its IP and MAC.", "Return them as {IP: MAC}."],
     why="In the lab the host <i>is</i> the gateway of every lab network. These pairs become static ARP "
         "bindings, so anyone claiming to be the gateway with another MAC is caught at once.")
func(MAIN, "router_binding", "local mode only: finds your router's IP and asks it for its MAC address.",
     steps=["Look up the default route to get the router's IP (conf.route).",
            "Send one ARP request to get its MAC (getmacbyip).",
            "Return {router IP: MAC}, or nothing if the router does not answer."],
     why="The pair becomes a static ARP binding, and the router's IP plus your own IP are whitelisted, so "
         "NetGuard never blocks your own internet. Note: the MAC is learned when NetGuard starts. If someone "
         "is already spoofing the router at that moment, the wrong MAC could be learned, so start NetGuard "
         "before trusting the network.")
H3("cmd_run(): starting live capture")
simple("the “run” command: picks interfaces, checks root, sets up the firewall and database, starts capture, "
       "and cleans everything up when you press Ctrl+C.")
listing(MAIN, "cmd_run")
B("Line by line: choose interfaces → refuse to run without root → lab or local settings → firewall setup → "
  "database → create NetGuard (with static ARP bindings) → create the Sniffer → start the ticker → "
  "start capture → run the dashboard (or just print alerts with --no-api).",
  f"If capture cannot start, {c('CaptureError')} is caught: a clear message, exit code 2.",
  f"The {c('finally')} block always runs: stop capture, stop NetGuard, close blocks in the database, remove "
  "all firewall rules. So a crash or Ctrl+C never leaves anyone blocked.")

H2("4.2 class Sniffer (capture/sniffer.py)")
func(SNIF, "CaptureError", "a named error meaning “capture could not start or has stopped”.",
     why="cmd_run can catch exactly this problem and print a helpful message instead of a long traceback.",
     title="class CaptureError")
func(SNIF, "Sniffer.__init__", "prepares the sniffer: which cards, which filter, the queue and the counters.",
     steps=[f"{c('ifaces')}: the card names to listen on.",
            f"{c('bpf')} = “ip or arp”: the kernel filter. IPv6 and anything else is dropped before Python sees it, which saves CPU.",
            f"{c('on_packet')}: the function to call for each packet (NetGuard.handle_raw).",
            f"{c('queue')}: a thread-safe waiting line with room for {CFG.queue_size:,} packets.",
            f"{c('captured')}, {c('dropped')}: counters shown on the dashboard.",
            f"{c('_stop')}: a flag (threading.Event) used to tell the worker thread to finish."],
     title="Sniffer.__init__()")
func(SNIF, "Sniffer._enqueue", "called by Scapy for every packet: count it and put it in the queue. That's all.",
     steps=["captured += 1.", "put_nowait(): add to the queue without waiting.",
            "If the queue is full: dropped += 1 (the packet is skipped, capture is never blocked)."],
     why="This runs in Scapy's receiving thread. Anything slow here would make the kernel drop packets "
         "during a flood. Keeping it tiny is the whole protection.", title="Sniffer._enqueue()")
func(SNIF, "Sniffer._work", "the detector thread: forever take the next packet from the queue and analyse it.",
     steps=["Loop until the stop flag is set.", "Wait up to 0.2 s for a packet (so a stop request is noticed quickly).",
            "Call on_packet(packet) → decode → detect → respond.",
            "If anything throws, log it and continue with the next packet."],
     why="One strange packet must never stop the whole IDS.", title="Sniffer._work()")
func(SNIF, "Sniffer.start", "starts listening, and checks that listening really started.",
     steps=["Start the detector thread (_work).",
            "Start Scapy's AsyncSniffer on the card(s) with the filter, prn=_enqueue (call for each packet) and store=False (do not keep packets in memory).",
            "Scapy puts the card in promiscuous mode by default. This needs root.",
            "Wait 0.3 s, then check alive. If Scapy failed (wrong card, no permission), stop and raise CaptureError with Scapy's reason."],
     why="Scapy opens the card inside its own thread, so an error there would otherwise be silent: NetGuard "
         "would look like it was running while seeing nothing.", title="Sniffer.start()")
func(SNIF, "Sniffer.alive", "True while Scapy's receiving thread is running without an error.",
     title="alive (property)")
func(SNIF, "Sniffer.error", "the reason capture failed (Scapy's error message), or None.", title="error (property)")
P(f"The ticker checks {c('alive')} every second. If capture stops later (for example the Wi-Fi card is "
  "unplugged), NetGuard logs “packet capture stopped: …” once, and the dashboard stats show "
  f"{c('capture_alive: false')} and {c('capture_error')}:")
snippet(RT, "if self.sniffer is not None and not self.sniffer.alive", 3, "capture-health check in NetGuard.tick")
func(SNIF, "Sniffer.stop", "stops capture and the detector thread cleanly.",
     steps=["Stop Scapy (ignore the error if it already stopped).", "Set the stop flag so _work() ends within 0.2 s.",
            "Wait up to 2 s for the worker thread to finish."], title="Sniffer.stop()")
func(SNIF, "Sniffer.backlog", "how many packets are waiting in the queue right now.",
     why="If it keeps growing, analysis is slower than the traffic; if it reaches the limit, drops start.",
     title="backlog (property)")

H2("4.3 From packet to rules (runtime.py)")
func(RT, "NetGuard.handle_raw", "the entry point for every packet, live or replayed: decode it, then analyse it.",
     steps=["decode() the Scapy packet. If decoding throws, count decode_errors and skip the packet.",
            "None (IPv6 or not IP) → ignore.",
            "With --show-packets, print the one-line description.",
            "Pass the PacketSummary to handle_packet()."],
     why="A malformed packet must not stop live capture or a pcap replay.", title="NetGuard.handle_raw()")
func(RT, "NetGuard._is_ingress", "in the lab, keeps only one copy of a packet that was seen on two networks.",
     steps=["Unknown interface (local mode) or ARP → always keep.",
            "Otherwise keep it only on the interface whose subnet contains the source IP (where it <i>entered</i>)."],
     why="The host routes between the lab bridges, so a packet from the attacker (ng-inet) to the web server "
         "(ng-dmz) is captured twice: when it enters and when it leaves. Counting both would double every count "
         "and trigger rules too early. ARP never crosses a router, so it is always kept.",
     title="NetGuard._is_ingress()")
func(RT, "NetGuard.handle_packet", "drops duplicates, counts the traffic, runs the rules and acts on each alert.",
     steps=["Skip if not the ingress copy.", "Add to the per-second traffic counters (dashboard chart).",
            "engine.process(packet) → list of alerts.",
            "For each alert, the responder decides: log, alert or block; then the alert is shown, stored, and a block is published."],
     title="NetGuard.handle_packet()")
H2("4.4 Replay: the same pipeline from a file")
P(f"{c('python -m netguard replay file.pcap')} reads a saved capture with Scapy's PcapReader and calls the same "
  f"handle_raw() for every packet ({loc(MAIN, 'cmd_replay')}). The rules use the packet's own time, so a replay "
  "gives exactly the same alerts as the live run did. This is how the tests check every rule without root, "
  "Docker or a network.")

# ================================================================== 5. decoding
H1("5. Decoding")
simple("decoding means opening each header of the packet and copying the fields the rules need into a "
       "PacketSummary. One main function, decode(), calls one small helper per header.")
say("decode() checks which layers the packet has. Ethernet gives the MACs; if it is ARP we read the claim "
    "“IP X is at MAC Y” and stop; otherwise, without IPv4 we skip the packet; with IPv4 we read the IPs and TTL, "
    "then exactly one of TCP (ports, flags, first 1024 bytes of data), UDP (ports, DNS question name) or ICMP "
    "(type). Padding bytes are removed, and ICMP error messages are not confused with real TCP/UDP.")
pre("""  Ethernet (L2) ─┬─ ARP (L2) ...................... read_arp   → ARP spoofing rule
                 └─ IPv4 (L3) ─┬─ TCP (L4) ─ data .... read_tcp   → port scan, SYN flood, brute force, web
                               ├─ UDP (L4) ─ DNS ..... read_udp   → DNS tunnelling
                               └─ ICMP ............... icmp_type  → ICMP flood, ping sweep""")
func(DEC, "decode", "the main decoder: reads the packet layer by layer and returns a PacketSummary (or None).",
     steps=["Create the PacketSummary with the packet's time, length and interface.",
            "Ethernet header? → read_ethernet (MACs).",
            "ARP? → read_arp and return (ARP has no IP layer).",
            "No IPv4? → return None (not analysed: IPv6 and others).",
            "read_ip, then exactly one of read_tcp / read_udp / ICMP type."],
     why="haslayer() checks the exact class. An ICMP “port unreachable” error quotes the old TCP/UDP header "
         "inside it; Scapy calls that copy TCPerror/UDPerror, which are different classes, so the packet stays "
         "“ICMP” and is not counted as real TCP/UDP traffic. A test checks this.")
func(DEC, "read_ethernet", "copies the sender and receiver MAC addresses, in lower case.")
func(DEC, "read_arp", "copies the ARP claim: “IP psrc is at MAC hwsrc”, plus the operation and the asked-for IP.",
     why="That claim is exactly what an ARP spoofer lies about, so these are the fields the ARP rule checks. "
         "src_ip/dst_ip are filled too so the dashboard can show who talked to whom.")
func(DEC, "read_ip", "copies the source and destination IP and the TTL; sets proto to “IP” for now.")
func(DEC, "read_tcp", "copies ports, flags and the first part of the data.",
     why="str(tcp.flags) gives letters in the fixed order F S R P A U E C, so comparisons like == \"SA\" are reliable.")
func(DEC, "read_udp", "copies the ports; for a DNS question, the name asked; otherwise the data.",
     steps=["Ports.", "DNS question (qr = 0) with a question record → decode the name from bytes (bad bytes are replaced, never a crash) and remove the final dot.",
            "Anything else → keep the data with app_data()."],
     why="Only questions matter for tunnelling: the hidden data is inside the name the client asks for.")
func(DEC, "app_data", "returns the application data after the TCP/UDP header, without padding, at most 1024 bytes.",
     steps=["Take the bytes after the header.", "If Scapy found a Padding layer, cut that many bytes off the end.",
            f"Keep the first {CFG.payload_bytes} bytes (capture.payload_bytes in config.yaml)."],
     why="An Ethernet frame must be at least 60 bytes, so a short packet like the FTP reply “530” is filled up "
         "with zeros. Those zeros were never sent by the program and must not be treated as data. 1024 bytes "
         "is enough for an HTTP request line, an FTP reply or a form, and keeps memory small.")

# ================================================================== 6. framework
H1("6. Detection framework")
simple("the engine is the referee: it hands every packet to every rule, collects their alerts, and stops "
       "identical alerts from repeating more than once a second. Rules do the counting with sliding windows.")
H2("6.1 Settings of a rule (config.yaml)")
P("Every rule has a section under rules: in config.yaml. Three settings exist for every rule: enabled, "
  "severity and cooldown_s. The others are the rule's own thresholds. Example:")
snippet("config.yaml", "  portscan:", 7, "config.yaml, port-scan section")
func(CONF, "RuleConfig", "holds one rule's settings; get(name, default) reads a threshold.",
     why="A rule never hard-codes its limits. To tune detection you edit config.yaml and restart; no code changes.",
     title="class RuleConfig (netguard/config.py)")
H2("6.2 The Rule base class")
func(BASE, "Rule", "the template every rule follows: a name, an attack label, a layer, and process(packet) → list of alerts.",
     steps=[f"{c('rule_id')}: its section in config.yaml. {c('attack')}: the dashboard name. {c('layer')}: OSI layer.",
            f"{c('__init__')}: stores the settings and default severity.",
            f"{c('process(p)')}: each rule writes its own; returns [] (nothing) or [Alert].",
            f"{c('alert(p, evidence, **changes)')}: builds the Alert. By default the packet's <b>sender</b> is the attacker and its IP is blocked. A rule passes other values only when that is wrong."],
     why="Every rule looks the same, so a new rule is short and easy to review. Exceptions to “sender = "
         "attacker”: the FTP rule (attacker is the receiver), the ARP rule (block the MAC), the distributed "
         "SYN flood (block nobody).", title="class Rule and alert()")
snippet("netguard/detect/rules/__init__.py", "ALL_RULES", 11, "the list of all rules (registry)")
P("To add a rule: write rules/&lt;name&gt;.py with a Rule subclass, add it to ALL_RULES, add its section to "
  "config.yaml, and add tests to tests/unit/test_rules.py.")
H2("6.3 DetectionEngine (detect/engine.py)")
func(ENG, "DetectionEngine.__init__", "creates one object for every enabled rule.",
     steps=["For each rule class in ALL_RULES: skip it if disabled in config.yaml.",
            "The ARP rule also receives the static IP → MAC bindings (gateways, your router).",
            "Each rule object keeps its own counters for the whole run."], title="DetectionEngine.__init__()")
func(ENG, "DetectionEngine.process", "gives one packet to every rule and returns the alerts that pass the cooldown.",
     steps=["For each rule: call rule.process(packet).",
            "If the rule throws an error: log it (with the rule name and the packet), count rule_errors, continue with the next rule.",
            "Each alert: if it is cooling down, count it as suppressed; otherwise keep it.",
            "Memory guard: if more than 100,000 cooldown entries exist, forget them all."],
     why="Isolation: one buggy rule cannot blind the other eight.", title="DetectionEngine.process()")
func(ENG, "DetectionEngine._cooling_down", "returns True if the same alert was sent less than 1 second ago.",
     steps=["Key = (rule, attack name, attacker, severity). The attacker is the block key, or the IP.",
            "If the last alert with this key is younger than cooldown_s → True (suppress).",
            "Otherwise remember this alert's time → False (let it through)."],
     why="During an attack the same alert is let through once per second. Each one adds risk points: a HIGH "
         "attack scores 40, then 80 a second later, and is blocked within the 2-second goal, without sending "
         "thousands of copies to the dashboard. Severity is part of the key, so an escalation (HIGH → CRITICAL) "
         "is never held back.", title="DetectionEngine._cooling_down()")
func(ENG, "DetectionEngine.forget", "clears the cooldowns of one attacker (after an unblock or a test reset).",
     title="DetectionEngine.forget()")

H2("6.4 Sliding windows (detect/window.py)")
simple("a sliding window answers “how many times did this source do X in the <b>last N seconds</b>?”. "
       "Imagine a list of timestamps: add the new one on the right, throw away the old ones on the left, and "
       "count what is left.")
func(WIN, "SlidingCounter.add", "records one event for a key and returns how many events that key had in the window.",
     steps=["Find the key's deque of times (create it if new; if there are already 50,000 keys, prune first).",
            "Append the new time on the right.",
            "Remove times from the left while they are ≤ now − window.",
            "Return the length: the number of events in the last window seconds."],
     why="A deque adds on the right and removes on the left in constant time, and packets arrive in time order, "
         "so the oldest time is always on the left. Each time is added once and removed once.",
     title="SlidingCounter.add()")
func(WIN, "SlidingCounter.count", "same as add, but without adding: just “how many right now?”.",
     why="The SYN-flood rule uses it to read the number of completed handshakes (ACKs).", title="SlidingCounter.count()")
func(WIN, "SlidingCounter.prune", "memory guard: deletes keys whose newest event is older than the window.",
     why="A flood with thousands of fake source addresses would otherwise create a key for each forever.",
     title="SlidingCounter.prune()")
listing(WIN, "SlidingCounter.reset", "SlidingCounter.reset() — forget one key")
func(WIN, "DistinctCounter.add", "records (time, value) for a key and returns how many <b>different</b> values the key touched in the window.",
     steps=["Append (time, value) to the key's deque and add 1 to that value's count.",
            "Remove old entries from the left; subtract 1 from their value's count; delete a value whose count reaches 0.",
            "Return the number of values still counted = distinct values in the window."],
     why="Used for “how many different ports” (port scan) and “how many different hosts” (ping sweep). "
         "Probing port 80 a hundred times still counts as 1 port.", title="DistinctCounter.add()")
listing(WIN, "DistinctCounter.values", "DistinctCounter.values() — which values are in the window")
H3("Worked example: DistinctCounter, 5-second window, one source")
table([
    ["Time (s)", "Port", "Entries kept", "Distinct", "What happened"],
    ["0.0", "22", "(0.0,22)", "1", "first port"],
    ["0.1", "80", "(0.0,22) (0.1,80)", "2", "new port"],
    ["0.2", "80", "(0.0,22) (0.1,80) (0.2,80)", "2", "port 80 again: still 2"],
    ["5.05", "443", "(0.1,80) (0.2,80) (5.05,443)", "2", "0.0 ≤ 5.05 − 5 → port 22 left the window"],
], [16, 12, 66, 16, 64])

# ================================================================== 7. rules
H1("7. The 9 detection rules")
simple("each rule watches for one attack. Most count something in a time window and alert when a limit is "
       "crossed. Below, every rule has: the idea, the exact condition, the real code, a real example alert, "
       "how it avoids false alarms, and its limits.")
table([
    ["Rule (rule_id)", "Layer", "Fires when (current config.yaml)", "Severity", "Blocks"],
    ["Port scan (portscan)", "L4", f"> {p('portscan', 'distinct_ports')} different ports of one host in {p('portscan', 'window_s')} s; > {p('portscan', 'critical_ports')} → CRITICAL", "HIGH / CRITICAL", "sender IP"],
    ["SYN flood (synflood)", "L4", f"> {p('synflood', 'syn_per_window')} SYN in {p('synflood', 'window_s')} s to one service and < {p('synflood', 'max_ack_ratio'):.0%} handshakes completed; or > {p('synflood', 'distributed_syn_per_window')} SYN/s to one server from any sources", "HIGH", "sender IP / nobody"],
    ["ICMP flood (icmp_flood)", "L3", f"> {p('icmp_flood', 'echo_per_window')} pings in {p('icmp_flood', 'window_s')} s from one source", "HIGH", "sender IP"],
    ["Ping sweep (ping_sweep)", "L3", f"pings to > {p('ping_sweep', 'distinct_hosts')} different hosts in {p('ping_sweep', 'window_s')} s", "MEDIUM", "sender IP"],
    ["ARP spoofing (arp_spoof)", "L2", "known IP claimed by another MAC, or one MAC claiming a second IP", "HIGH", "attacker MAC"],
    ["FTP brute force (ftp_bruteforce)", "L7", f"> {p('ftp_bruteforce', 'failures')} “530” replies to one client in {p('ftp_bruteforce', 'window_s')} s", "HIGH", "receiver IP"],
    ["SSH brute force (ssh_bruteforce)", "L4", f"> {p('ssh_bruteforce', 'connections')} new connections to port 22 in {p('ssh_bruteforce', 'window_s')} s", "HIGH", "sender IP"],
    ["Web attack (web_attack)", "L7", "decoded HTTP text matches a SQL injection / XSS / path traversal pattern", "HIGH", "sender IP"],
    ["DNS tunnelling (dns_tunnel)", "L7", f"name > {p('dns_tunnel', 'max_name_length')} characters, or a label of ≥ {p('dns_tunnel', 'entropy_min_label')} characters with entropy > {p('dns_tunnel', 'entropy_threshold')}", "MEDIUM", "sender IP"],
], [36, 13, 75, 22, 28])

# ---- 7.1 port scan
H2("7.1 Port scan")
simple("a scanner knocks on many doors (ports) of one computer to find which are open. NetGuard counts how "
       "many <b>different</b> ports one source knocks on, on one host, in 5 seconds.")
P("<b>Idea.</b> A normal client talks to one or two ports of a server. nmap -sS sends a bare SYN to each port "
  "and never finishes the handshake. Stealth scans use flag combinations that no real program sends: FIN "
  "alone, no flags at all (NULL), or FIN+PSH+URG (XMAS, “lit up like a Christmas tree”).")
snippet(R + "portscan.py", "PROBE_TYPES", 1, "the probe flag patterns")
func(R + "portscan.py", "PortScanRule.process", "if this is a probe, add its port to the set for (source, target) and alert when the set is too big.",
     steps=["Only TCP packets whose flags (ECN ignored) are S, F, empty or FPU.",
            "Key = (source IP, destination IP); value = destination port; DistinctCounter with a 5 s window.",
            f"More than {p('portscan', 'distinct_ports')} different ports → alert, HIGH. More than {p('portscan', 'critical_ports')} → CRITICAL."],
     title="PortScanRule.process()")
rule = PortScanRule(CFG.rule("portscan"))
n, a = first_alert(rule, [mk(ts=1000 + i * 0.01, dport=i + 1) for i in range(40)])
example("Example 1: SYN scan, one probe every 10 ms", n, a, "SYNs from 198.51.100.50 to ports 1, 2, 3, … of 172.16.0.66")
rule = PortScanRule(CFG.rule("portscan"))
n, a = first_alert(rule, [mk(ts=1000 + i * 0.0002, dport=i + 1, tcp_flags="FPU") for i in range(300)],
                   want=lambda x: x.severity.value == "CRITICAL")
example("Example 2: fast XMAS scan escalates to CRITICAL", n, a, "XMAS probes (FPU), one every 0.2 ms")
P("<b>Avoiding false alarms.</b> The victim's replies (SYN-ACK “SA”, RST-ACK “RA”) also touch many ports, but "
  "they are not probe patterns, so the victim never looks like a scanner. A browser opening many connections "
  "uses the same port (443) on each server, so it counts as 1.")
P("<b>Timeline.</b> nmap scans 1,000 ports in about 0.2 s. At port 16: HIGH alert, 40 points (ALERT). At port "
  "101: CRITICAL; severity is part of the cooldown key, so it is not held back: 40 + 70 = 110, capped at 100 "
  "→ blocked within a fraction of a second.")
P("<b>Limits.</b> A slow scan (fewer than 16 ports per 5 s) and a horizontal scan (one port on many hosts) "
  "are not detected by this rule.")
say("A port scanner sends probe packets (SYN, FIN, NULL or XMAS) to many ports. For each source and target "
    "we count distinct destination ports in a 5-second sliding window. Over 15 is HIGH, over 100 is CRITICAL "
    "and blocks at once. Only probe flags count, so the victim's replies never make it look like a scanner.")

# ---- 7.2 syn flood
H2("7.2 TCP SYN flood")
simple("each SYN makes the server keep a seat reserved and wait for the third handshake step. A flood sends "
       "SYNs fast and never comes back, so all seats fill and real users are refused.")
func(R + "synflood.py", "SynFloodRule.process", "per (attacker, server, port): count SYNs and completed handshakes in 1 s; too many SYNs with too few completions is a flood.",
     steps=["Key = (source, destination, destination port): one attacker against one service.",
            "A bare ACK (flags “A”) → count it as a completed handshake; done.",
            "Not a SYN → ignore. A SYN → count it.",
            f"Rule 1: SYNs > {p('synflood', 'syn_per_window')} in {p('synflood', 'window_s')} s <b>and</b> ACKs / SYNs < {p('synflood', 'max_ack_ratio')} → alert, block the source.",
            f"Rule 2 (only if rule 1 did not fire): all SYNs to this server from anyone > {p('synflood', 'distributed_syn_per_window')} in 1 s → “SYN Flood (distributed)”, no block."],
     title="SynFloodRule.process()")
rule = SynFloodRule(CFG.rule("synflood"))
n, a = first_alert(rule, [mk(ts=1000 + i * 0.001) for i in range(300)])
example("Example 1: hping3-style flood, 1,000 SYN/s, no ACKs", n, a, "SYN every 1 ms from 198.51.100.50 to 172.16.0.66:80")
rule = SynFloodRule(CFG.rule("synflood"))
n, a = first_alert(rule, [mk(ts=1000 + i * 0.0005, src_ip=f"10.{i // 250 % 250}.{i % 250}.1") for i in range(3000)])
example("Example 2: spoofed random sources (hping3 --rand-source)", n, a, "SYN every 0.5 ms, every one from a different source address")
P("<b>Avoiding false alarms.</b> A busy but honest client finishes its handshakes, so ACKs ≈ SYNs (ratio "
  "near 1) and it is not flagged. A fast port scan sends one SYN to each of many ports, so per port it never "
  "reaches 100: it is reported by the port-scan rule instead. Spoofed sources are not blocked (they would be "
  "innocent addresses).")
P("<b>Timeline.</b> At 1,000 SYN/s the 101st SYN arrives after 0.1 s with 0 ACKs → HIGH, 40 points. One "
  "second later (cooldown) another alert → 80 points → blocked.")
P("<b>Limits.</b> A slower flood (under 100 SYN/s per service) is not flagged; that is the price of no false "
  "alarms on busy servers.")
say("A SYN flood starts many handshakes and never finishes them. Per attacker and service we count SYNs and "
    "completing ACKs in a one-second window. Over 100 SYNs with under 20 % completed is a flood and the source "
    "is blocked. Over 1,000 SYN/s from many sources is a distributed flood: we alert but don't block, because "
    "those sources are usually fake.")

# ---- 7.3 icmp
H2("7.3 ICMP flood and ping sweep")
simple("a <b>flood</b> is one source pinging one victim very fast. A <b>sweep</b> is one source pinging many "
       "different addresses to find which computers exist.")
func(R + "icmp.py", "IcmpFloodRule.process", "count ping requests per source in 1 s; too many is a flood.",
     steps=["Only ICMP echo requests (type 8).", f"SlidingCounter per source IP, window {p('icmp_flood', 'window_s')} s.",
            f"More than {p('icmp_flood', 'echo_per_window')} → alert."], title="IcmpFloodRule.process()")
func(R + "icmp.py", "PingSweepRule.process", "count how many different hosts one source pinged in 5 s; too many is a sweep.",
     steps=["ICMP echo requests (8) and timestamp requests (13, which nmap -sn also sends).",
            f"DistinctCounter: key = source, value = destination, window {p('ping_sweep', 'window_s')} s.",
            f"More than {p('ping_sweep', 'distinct_hosts')} different hosts → alert (MEDIUM: it is reconnaissance, not damage)."],
     title="PingSweepRule.process()")
rule = IcmpFloodRule(CFG.rule("icmp_flood"))
n, a = first_alert(rule, [mk(ts=1000 + i * 0.002, proto="ICMP", icmp_type=8, sport=None, dport=None, tcp_flags=None) for i in range(200)])
example("Example: ping flood, 500 per second", n, a, "ICMP echo request every 2 ms")
rule = PingSweepRule(CFG.rule("ping_sweep"))
n, a = first_alert(rule, [mk(ts=1000 + i * 0.1, proto="ICMP", icmp_type=8, dst_ip=f"172.16.0.{i + 1}", sport=None, dport=None, tcp_flags=None) for i in range(30)])
example("Example: ping sweep", n, a, "pings to 172.16.0.1, .2, .3, … every 0.1 s")
P("<b>Avoiding false alarms.</b> Replies (type 0) are ignored, so the victim answering a flood is never "
  "flagged. Normal ping (1 per second) is far below 50.")
P("<b>Limits.</b> On the same subnet, nmap -sn run as root uses ARP instead of ICMP, which these rules do not "
  "see.")
say("For a flood we count echo requests per source in one second, over 50 alerts. For a sweep we count how "
    "many different hosts one source pings in five seconds, over 10 alerts. Replies are ignored so victims "
    "aren't blamed.")

# ---- 7.4 arp
H2("7.4 ARP spoofing")
simple("NetGuard keeps a notebook “this IP belongs to this MAC”. If someone suddenly claims an IP that already "
       "belongs to another MAC (often the router), that is a lie: an ARP spoofing attack.")
P("<b>Idea.</b> ARP has no passwords, so anyone can send “192.168.1.1 is at <i>my</i> MAC”. Victims believe it "
  "and send their router traffic to the attacker, who reads it and passes it on (man in the middle).")
func(R + "arp_spoof.py", "ArpSpoofRule.__init__", "creates the notebook (table) and writes the static bindings into it.",
     steps=[f"relearn_after = {p('arp_spoof', 'relearn_after_s')} s, multi_ip_window = {p('arp_spoof', 'multi_ip_window_s')} s.",
            "Static bindings come from config.yaml plus the extra ones from the engine (lab gateways, your router).",
            "Each entry is a Binding(mac, last_seen, static).",
            "The same table is also kept backwards (ips_of: MAC → its IPs), so “which IPs does this MAC own?” "
            "is one lookup. At most 50,000 entries: when full, the learned entries silent longest are "
            "forgotten (static ones never are)."], title="ArpSpoofRule.__init__()")
func(R + "arp_spoof.py", "ArpSpoofRule.process", "compares each ARP claim with the notebook.",
     steps=["Ignore non-ARP, missing fields, or claims for 0.0.0.0 (ARP probes, RFC 5227).",
            f"<b>IP not in the notebook.</b> Does the same MAC own another (non-static) IP, seen in the last {p('arp_spoof', 'multi_ip_window_s')} s? "
            "No → write the new pair down, no alert. Yes → alert “MAC (owner of X) now also claims to be Y” (rule 2).",
            "<b>Same MAC as written.</b> Normal; update last_seen.",
            f"<b>Different MAC.</b> If the entry is learned (not static) and the old owner has been silent more than "
            f"{p('arp_spoof', 'relearn_after_s')} s → accept the change (a replaced machine). Otherwise → alert (rule 1).",
            "Alerts block the attacker's <b>MAC</b>."],
     why="The IP inside a spoofed ARP packet is the victim's (the router's). Blocking that IP would cut off the "
         "router, so the liar's MAC is blocked instead. There is no Cisco ACL for it (ACLs work on IPs); the "
         "switch-level defence is port security / Dynamic ARP Inspection.", title="ArpSpoofRule.process()")
GW, GWMAC, BAD = "172.16.0.1", "02:42:ac:10:00:01", "02:42:ac:10:00:14"
rule = ArpSpoofRule(CFG.rule("arp_spoof"), extra_static={GW: GWMAC})
n, a = first_alert(rule, [mk(proto="ARP", arp_op=2, arp_psrc=GW, arp_hwsrc=BAD, arp_pdst="172.16.0.10",
                             src_ip=GW, dst_ip="172.16.0.10", src_mac=BAD, sport=None, dport=None, tcp_flags=None)])
example("Example 1: someone claims to be the gateway (static binding)", n, a, f"ARP reply “{GW} is at {BAD}”; the gateway's real MAC is {GWMAC}")
rule = ArpSpoofRule(CFG.rule("arp_spoof"))
pk = [mk(ts=1000, proto="ARP", arp_op=2, arp_psrc="172.16.0.20", arp_hwsrc=BAD, arp_pdst="172.16.0.10", src_mac=BAD, sport=None, dport=None, tcp_flags=None),
      mk(ts=1005, proto="ARP", arp_op=2, arp_psrc="172.16.0.30", arp_hwsrc=BAD, arp_pdst="172.16.0.10", src_mac=BAD, sport=None, dport=None, tcp_flags=None)]
n, a = first_alert(rule, pk)
example("Example 2: one MAC claims a second IP", n, a, "the insider 172.16.0.20 announces itself, then 5 s later claims 172.16.0.30 with the same MAC")
P("<b>Static bindings</b> never change. They are: entries in config.yaml; the host's own address on every "
  "watched lab bridge (in the lab the host <i>is</i> the gateway, so spoofing the gateway is caught from the "
  "first fake packet, even if the attack started before NetGuard); and in local mode, your router's MAC, "
  "learned once at start-up.")
P("<b>Limits.</b> If NetGuard has never seen the real owner of a learned IP, the first claim is trusted. Proxy-"
  "ARP routers and machines with several IPs on one card can trigger rule 2. A new DHCP address for the same "
  "laptop within 60 s also looks like rule 2.")
say("We keep a table of which MAC owns each IP. If a known IP is claimed by a different MAC, or one MAC "
    "suddenly claims a second IP, it is ARP spoofing. Gateways and the router are fixed in the table, so "
    "impersonating them is caught at the first packet. We block the attacker by MAC, because the IP in the "
    "packet belongs to the victim.")

# ---- 7.5 brute force
H2("7.5 FTP and SSH brute force")
simple("a brute-force attack guesses passwords again and again. For FTP we count the server's “wrong "
       "password” replies; for SSH, which is encrypted, we count how often the attacker opens new connections.")
func(R + "bruteforce.py", "FtpBruteForceRule.process", "count “530 Login incorrect” replies sent to each client in 30 s.",
     steps=["Only TCP packets <b>from</b> port 21 whose data starts with “530” (RFC 959 code for failed login).",
            "The reply goes server → attacker, so the attacker is the packet's <b>destination</b>.",
            f"More than {p('ftp_bruteforce', 'failures')} in {p('ftp_bruteforce', 'window_s')} s → alert; roles are swapped so the attacker is blocked, not our FTP server."],
     title="FtpBruteForceRule.process()")
rule = FtpBruteForceRule(CFG.rule("ftp_bruteforce"))
n, a = first_alert(rule, [mk(ts=1000 + i, src_ip="172.16.0.67", dst_ip=ATT, sport=21, dport=40000 + i, tcp_flags="PA",
                             src_mac="02:42:ac:10:00:43", dst_mac=ATT_MAC, payload=b"530 Login incorrect.\r\n") for i in range(10)])
example("Example: hydra against FTP", n, a, "one “530 Login incorrect.” per second from the FTP server 172.16.0.67 to 198.51.100.50")
func(R + "bruteforce.py", "SshBruteForceRule.process", "count new SSH connections (SYN to port 22) per source in 60 s.",
     steps=["Only SYNs (ECN ignored) to port 22.", f"More than {p('ssh_bruteforce', 'connections')} in {p('ssh_bruteforce', 'window_s')} s → alert."],
     why="SSH is encrypted, so we cannot read “wrong password”. But OpenSSH allows only about 6 tries per "
         "connection, so guessing tools keep reconnecting. Measured with hydra -t 4: about 5 connections per 25 s, "
         "so the window is 60 s.", title="SshBruteForceRule.process()")
rule = SshBruteForceRule(CFG.rule("ssh_bruteforce"))
n, a = first_alert(rule, [mk(ts=1000 + i * 5, dport=22, sport=50000 + i) for i in range(12)])
example("Example: SSH guessing", n, a, "a new SSH connection every 5 s")
P("<b>Avoiding false alarms.</b> A user mistyping a password once or twice stays far below the limits.")
P("<b>Limits.</b> A very slow guesser (a few tries per minute) stays below the limits. FTP over TLS hides the "
  "530 replies.")
say("For FTP we read the server's plain-text reply 530, which means a failed login, and count them per "
    "client: more than 5 in 30 seconds is brute force, and since the reply goes to the attacker we block the "
    "receiver. SSH is encrypted, so we count new connections to port 22: more than 8 in a minute.")

# ---- 7.6 web
H2("7.6 Web attacks: SQL injection, XSS, path traversal")
simple("plain HTTP is readable text. NetGuard decodes the request (undoing the % encoding) and looks for "
       "fingerprints of known attacks, like an antivirus looks for virus signatures.")
table([
    ["Attack", "What the attacker sends", "What it tries to do"],
    ["SQL injection", "?id=1' OR 1=1--   ·   UNION SELECT   ·   '; DROP TABLE", "Change the database query: read or delete data."],
    ["XSS (cross-site scripting)", "&lt;script&gt;…   ·   onerror=alert(1)", "Run JavaScript in other users' browsers."],
    ["Path traversal", "../../etc/passwd", "Read files outside the web folder."],
], [32, 78, 64])
snippet(R + "web_attack.py", "SIGNATURES:", 11, "the signatures (regular expressions)")
func(R + "web_attack.py", "normalise", "turns the raw request into plain lower-case text an attacker cannot disguise.",
     steps=["Bytes → text (latin-1 never fails).", "URL-decode twice: %2527 → %27 → '. Also turns + into a space.",
            "Decode HTML entities (&amp;lt; → &lt;).", "Lower-case it."],
     why="Browsers and curl encode special characters, and attackers double-encode to slip past filters that "
         "decode only once.", title="normalise()")
raw = b"GET /?id=1%2527%2BOR%2B1%253D1-- HTTP/1.1"
P(f"Real example: {c(raw.decode())} → normalise() → {c(normalise(raw))}")
func(R + "web_attack.py", "match", "tries every signature on the normalised text and returns the first match.", title="match()")
func(R + "web_attack.py", "WebAttackRule.process", "check HTTP requests to ports 80/8080 against the signatures.",
     steps=["Only TCP to the web ports, with data.",
            "Only packets that start like an HTTP request (GET, POST, …) or contain “=” (a form). Random binary data is skipped.",
            "match() → alert with the matched text and the request line. The attack name (SQL Injection, XSS, Path Traversal) comes from the signature."],
     title="WebAttackRule.process()")
rule = WebAttackRule(CFG.rule("web_attack"))
n, a = first_alert(rule, [mk(tcp_flags="PA", payload=b"GET /products?id=1%27+OR+1%3D1-- HTTP/1.1\r\nHost: shop\r\n\r\n")])
example("Example: SQL injection as curl sends it", n, a, "GET /products?id=1%27+OR+1%3D1-- (URL-encoded)")
P("<b>Avoiding false alarms.</b> Patterns need attack structure (a quote followed by OR x=y, a script tag, "
  "two or more ../), not just a word like “select”. Normal requests are tested to stay clean.")
P("<b>Limits.</b> HTTPS is encrypted and cannot be inspected. Only the first 1024 bytes of each packet are "
  "checked. An attack split across two TCP packets, or a new trick no pattern covers, is missed.")
say("The web rule is signature-based. For HTTP requests to port 80 or 8080 it URL-decodes the text twice and "
    "decodes HTML entities, so encoded attacks are revealed, then matches OWASP-style patterns for SQL "
    "injection, XSS and path traversal. HTTPS can't be inspected because it's encrypted.")

# ---- 7.7 dns
H2("7.7 DNS tunnelling")
simple("malware can smuggle stolen data out by hiding it in DNS names, because DNS is almost never blocked. "
       "Such names are very long or look random, so NetGuard checks length and randomness.")
func(R + "dns_tunnel.py", "shannon_entropy", "measures how random a text is, in bits per character.",
     steps=["Count how often each character appears.", "For each character: p = count / length.",
            "Entropy = − sum of p × log2(p)."],
     why="Repeated letters → low (“aaaa” = 0). English-like words → about 2–3.3. Random letters and digits → "
         "high (the maximum for 36 symbols is log2(36) ≈ 5.2, but a 20–30 character label usually scores 3.8–4.5, "
         "because it is too short to contain every symbol).", title="shannon_entropy()")
ex = ["google", "mail-attachment", "internationalization", "aGVsbG8gd29ybGQgc2VjcmV0ZGF0YQ", "k3j9x2m8q7w1z5v4b6n0"]
mn, thr = p("dns_tunnel", "entropy_min_label"), p("dns_tunnel", "entropy_threshold")
rows = [["Label", "Length", "Entropy", "Checked?", "Alert?"]]
for w in ex:
    h = shannon_entropy(w.lower())
    checked = len(w) >= mn
    rows.append([c(w), len(w), f"{h:.2f}", "yes" if checked else f"no (< {mn} chars)", "yes" if checked and h > thr else "no"])
P("Real values from the function (threshold: labels of at least "
  f"{mn} characters with entropy above {thr}):")
table(rows, [62, 16, 18, 40, 38])
func(R + "dns_tunnel.py", "DnsTunnelRule.process", "checks each DNS question name for length and randomness.",
     steps=["No name, or a reverse lookup (ends in .in-addr.arpa or .ip6.arpa) → skip.",
            f"Name longer than {p('dns_tunnel', 'max_name_length')} characters → alert.",
            f"Otherwise, any label (part between dots) of at least {mn} characters with entropy > {thr} → alert."],
     why="Reverse lookups for IPv6 are always about 72 characters of single hex digits and every computer on an "
         "IPv6 network sends them, so without the skip every IPv6 network would trigger false alarms. They "
         "can't carry free text. Only names that <i>end</i> in a reverse zone are skipped.",
     title="DnsTunnelRule.process()")
rule = DnsTunnelRule(CFG.rule("dns_tunnel"))
dnsp = dict(proto="UDP", dport=53, tcp_flags=None, src_ip="172.16.0.10", dst_ip="172.16.0.68")
n, a = first_alert(rule, [mk(dns_qname="aGVsbG8gd29ybGQgc2VjcmV0ZGF0YQ.data.evil.com", **dnsp)])
example("Example 1: random-looking label", n, a, "query for aGVsbG8gd29ybGQgc2VjcmV0ZGF0YQ.data.evil.com")
rule = DnsTunnelRule(CFG.rule("dns_tunnel"))
n, a = first_alert(rule, [mk(dns_qname="part1-of-the-stolen-customer-database-encoded-in-many-words.x.evil.com", **dnsp)])
example("Example 2: very long name", n, a, "query for a 71-character name")
P("<b>Limits.</b> A tunnel using short, word-like labels, sent slowly, passes both tests. Each query is "
  "judged alone; NetGuard does not count the volume of queries per domain.")
say("Malware can hide data in DNS names. We flag a query name longer than 60 characters, or a label of 20+ "
    "characters whose Shannon entropy is above 3.8 bits per character, which means it looks random. Reverse "
    "lookups are skipped because they are long by design.")

# ================================================================== 8. robustness
H1("8. Robustness: what could go wrong, and how it is handled")
simple("a security tool must keep working when traffic is strange, broken or hostile. This table lists the "
       "tricky cases and where the code deals with them.")
table([
    ["Situation", "Risk", "How it is handled", "Tested by"],
    ["SYN with ECN bits (“SEC”)", "Scan, flood and SSH rules missed it: an easy evasion.", f"Rules compare {c('p.flags')} (E and C removed).", c("test_ecn_*")],
    ["Short frame with padding", "Zeros treated as data.", f"{c('app_data')} cuts the Padding layer.", c("test_ethernet_padding_is_not_payload")],
    ["ICMP error quoting TCP/UDP", "Counted as real TCP/UDP.", "haslayer checks exact classes.", c("test_icmp_error_is_not_tcp_or_udp")],
    ["Broken / truncated packet", "Crash stops a replay.", f"Scapy parses what it can; {c('handle_raw')} catches the rest.", c("test_truncated_packets_do_not_crash, test_undecodable_packet_is_counted_not_fatal")],
    ["A bug in one rule", "Other rules miss the packet.", "Each rule is isolated in the engine.", c("test_a_crashing_rule_does_not_stop_the_others")],
    ["Wrong interface / no root", "IDS looks alive but sees nothing.", f"{c('Sniffer.start')} raises CaptureError.", c("test_capture_on_missing_interface_fails_clearly")],
    ["Network card disappears", "Same, later.", f"Ticker checks {c('alive')}; logged once; stats show it.", "not automated (manual)"],
    ["Packet flood", "Capture falls behind.", "Capture only queues; drops are counted.", "not automated (lab stress run)"],
    ["Flood from fake IPs", "Memory keeps growing.", f"{c('prune')} at 50,000 keys; cooldowns cleared at 100,000.", c("test_prune_limits_memory")],
    ["Same packet on two lab bridges", "Every count doubled.", f"Ingress check {c('_is_ingress')}.", c("test_ingress_dedupe")],
    ["IPv6 reverse DNS", "False tunnelling alerts.", "Reverse zones skipped.", c("test_reverse_lookups_are_not_tunnelling")],
    ["Victim's replies to a scan", "Victim looks like a scanner.", "Only probe flags count.", c("test_portscan_ignores_victim_replies")],
    ["Busy honest client", "Flagged as SYN flood.", "Handshake completion ratio.", c("test_synflood_quiet_when_handshakes_complete")],
    ["Your router (local mode)", "Blocked by mistake; spoofing seen late.", "Router MAC pinned; your IP and router IP whitelisted.", "not automated (checked live)"],
], [33, 38, 55, 48])

# ================================================================== 9. testing
H1("9. Testing and demonstrating")
table([
    ["What", "File", "How"],
    ["Decoder", c("tests/unit/test_decoder.py"), "Build packets with Scapy, turn them into bytes and back (like a real capture), check each field."],
    ["Each rule", c("tests/unit/test_rules.py"), "Fires above its limit, stays quiet below, ignores normal look-alike traffic."],
    ["Edge cases", c("tests/unit/test_robustness.py"), "ECN, padding, ICMP errors, broken packets, crashing rule, bad interface, reverse DNS."],
    ["Windows", c("tests/unit/test_window.py"), "Counting, forgetting old events, memory limit."],
    ["Whole pipeline", c("tests/unit/test_pipeline.py"), "Replays the pcaps in tests/pcaps (synthetic, plus 9 captured with nmap, hping3, hydra, arpspoof, curl and dig) and compares with expected.json. A 15-minute normal-traffic capture (normal.pcap, 5,133 packets) must give 0 alerts."],
    ["Same as Wireshark", c("tools/compare_wireshark.py"), "Decodes a pcap with NetGuard and with tshark and compares the fields packet by packet."],
], [26, 52, 96])
H2("Commands for a demo")
pre("""  .venv/bin/pytest -q                                              # all tests, about 15 s
  python -m netguard replay tests/pcaps/real/real_portscan.pcap    # replay one real attack, print alerts
  ./run_demo.sh                                                    # dashboard + replayed attacks, no root
  ./run_live.sh --no-api --show-packets                            # live on your own Wi-Fi: packets + alerts
  sudo .venv/bin/python -m netguard run                            # the lab (after docker compose up)""")

# ================================================================== 10. Q&A
H1("10. Questions and answers")
QA = [
    ("Capture", [
        ("How does NetGuard get the packets?", "Scapy's AsyncSniffer listens on the network card in promiscuous mode with the kernel filter “ip or arp”. For each packet it calls Sniffer._enqueue(), which puts it on a queue; a separate detector thread analyses it."),
        ("What is promiscuous mode?", "A network-card mode that passes up every frame the card receives, not only frames addressed to its own MAC. Scapy turns it on by default."),
        ("Can NetGuard see everyone's traffic on Wi-Fi?", "No. On Wi-Fi each device's traffic is encrypted separately, and normal promiscuous mode only shows your own traffic plus broadcasts and multicast. On a switch you also see only your own traffic unless you use a mirror (SPAN) port. In the lab, the host is the router, so it sees everything."),
        ("Why does it need root?", "Opening a raw capture on a network card and switching it to promiscuous mode are privileged operations on Linux."),
        ("What does “ip or arp” do?", "It is a BPF filter compiled into the kernel. It drops everything that is not IPv4 or ARP before it reaches Python, saving CPU. NetGuard does not analyse IPv6."),
        ("Why use a queue and two threads?", "So receiving packets never waits for slow analysis. In a flood the capture thread only counts and queues each packet; if the queue (200,000) is full, the packet is counted as dropped instead of blocking capture."),
        ("What happens if the interface is wrong or goes away?", "At start, Sniffer.start() sees that Scapy failed and raises CaptureError with the reason; NetGuard prints it and exits cleanly. If capture stops later, the ticker notices within a second, logs it once, and the dashboard stats show capture_alive false."),
        ("What is store=False?", "It tells Scapy not to keep every packet in memory after the callback, so memory does not grow during long runs."),
        ("How do you choose the interface?", "-i if given; else the three lab bridges if they exist; else the computer's default interface (local mode)."),
        ("Why might a packet be seen twice in the lab, and what do you do?", "The host routes between lab bridges, so a routed packet is captured where it enters and where it leaves. NetGuard keeps only the copy on the bridge whose subnet contains the source IP (the ingress check)."),
        ("How can you test without a network?", "replay: it reads a pcap file and sends each packet through the same handle_raw(). Rules use packet timestamps, so the results are the same as live."),
    ]),
    ("Decoding", [
        ("What does the decoder produce?", "A PacketSummary: a small record with time, length, protocol, MACs, IPs, TTL, ports, TCP flags, ICMP type, ARP fields, DNS name and up to 1024 bytes of data."),
        ("Why not give Scapy packets straight to the rules?", "Rules stay simple, don't depend on Scapy, and can be tested with hand-made records. The same rules work on live and replayed traffic."),
        ("Why use the packet's timestamp and not the clock?", "So replaying a capture always gives the same alerts, and tests are repeatable."),
        ("How are TCP flags represented?", "As Scapy letters in the order F S R P A U E C: SYN = “S”, SYN-ACK = “SA”, XMAS = “FPU”, no flags = “”."),
        ("What is PacketSummary.flags and why does it exist?", "The flags without E and C (ECN congestion bits). A SYN sent as “SEC” is still a SYN; without this an attacker could hide a scan by setting those bits."),
        ("What is Ethernet padding and why remove it?", "Frames must be at least 60 bytes, so short packets are filled with zeros. Those zeros were never sent by the program, so app_data() cuts them off."),
        ("How do you avoid reading an ICMP error as TCP?", "haslayer() matches exact classes. The copy of the TCP/UDP header inside an ICMP error is TCPerror/UDPerror in Scapy, so the packet stays ICMP."),
        ("What happens with IPv6 or broken packets?", "IPv6 is filtered out by BPF, and decode() returns None for it in replays. A packet that makes decoding throw is counted in decode_errors and skipped."),
        ("How do you know the decoder is correct?", "test_decoder.py checks every field, and tools/compare_wireshark.py compares NetGuard's decoding with Wireshark's (tshark) packet by packet."),
    ]),
    ("Detection framework", [
        ("How does a rule decide?", "Most rules count events per source in a sliding time window and alert above a threshold from config.yaml. The web rule matches signatures; the ARP rule checks IP/MAC consistency; the DNS rule measures length and entropy."),
        ("What is a sliding window and how is it implemented?", "“The last N seconds.” Each key has a deque of timestamps: add the new time on the right, remove times older than now − N from the left, the length is the count."),
        ("Why a deque?", "Adding on the right and removing on the left are both constant-time, and packets arrive in time order."),
        ("SlidingCounter vs DistinctCounter?", "SlidingCounter counts events (how many SYNs); DistinctCounter counts different values (how many different ports or hosts)."),
        ("What is the cooldown?", "The same rule alerts the same attacker with the same severity at most once per second. It keeps the dashboard readable while repeated alerts still add risk points, so a HIGH attack is blocked within about a second."),
        ("What if a rule has a bug?", "The engine catches the error, logs the rule and the packet, counts rule_errors, and the other rules still run."),
        ("Where are the thresholds and how do you change one?", "In config.yaml under rules:. Edit the number and restart; rules read them with cfg.get()."),
        ("How do you add a new rule?", "Write a Rule subclass with process() in rules/<name>.py, add it to ALL_RULES, add its config section, and add tests."),
        ("How is memory kept under control?", "Counters prune keys whose newest event left the window once 50,000 keys exist; cooldowns are cleared above 100,000 entries."),
        ("Signature-based or anomaly-based?", "Both. Web attacks are signature-based. Scans, floods, sweeps and brute force are threshold (behaviour) based. ARP and DNS use consistency and randomness checks."),
    ]),
    ("Rules", [
        ("How is a port scan detected?", "Probe packets (SYN, FIN, NULL, XMAS) are counted per (source, target) as distinct destination ports in 5 s: over 15 HIGH, over 100 CRITICAL."),
        ("Why doesn't the scanned server look like a scanner?", "Its replies are SYN-ACK or RST-ACK, which are not probe patterns."),
        ("How do you detect XMAS / NULL / FIN scans?", "Their flags are “FPU”, “” and “F”, which are probe patterns, so they count like SYN probes."),
        ("How do you tell a SYN flood from a busy server?", "By the handshake completion ratio: real clients send the final ACK, a flood doesn't. Over 100 SYN/s with under 20 % completed is a flood."),
        ("Why isn't the distributed SYN flood blocked?", "The sources are usually fake (spoofed). Blocking them would block innocent addresses and not stop the flood, so it only alerts."),
        ("ICMP flood vs ping sweep?", "Flood: many pings from one source (over 50 per second). Sweep: pings to many different hosts (over 10 in 5 s)."),
        ("How is ARP spoofing detected?", "A table of IP → MAC. A known IP claimed by another MAC, or one MAC claiming a second IP, is spoofing. Gateways and your router are fixed entries."),
        ("Why block the ARP spoofer by MAC?", "The IP in the spoofed packet is the victim's (e.g. the router's). Blocking it would cut everyone off; the attacker's real identity on the LAN is its MAC."),
        ("Why is the FTP attacker the packet's destination?", "The rule reads the server's reply “530 Login incorrect”, which goes from the server to the attacker."),
        ("How can you detect SSH brute force if it's encrypted?", "By behaviour: guessing tools must keep opening new connections. Over 8 new connections to port 22 from one source in 60 s is flagged."),
        ("Why decode URLs twice?", "Attackers double-encode (%2527 → %27 → ') to slip past filters that decode once."),
        ("Can you detect attacks in HTTPS?", "No, the content is encrypted. Only plain HTTP on ports 80 and 8080 is inspected."),
        ("What is entropy?", "How random text is, in bits per character: −Σ p·log2(p). Words score about 2–3.3; random labels of 20–30 characters usually 3.8–4.5. NetGuard flags labels of 20+ characters above 3.8."),
        ("Why skip .ip6.arpa?", "IPv6 reverse lookups are always about 72 characters of hex digits and are sent by normal computers; they would cause false alarms and cannot carry hidden text."),
    ]),
    ("Limits", [
        ("What can NetGuard not detect?", "Attacks over IPv6; content inside encryption (HTTPS, SSH); slow attacks below the thresholds; horizontal port scans (one port, many hosts); attacks split across packets or beyond the first 1024 bytes; spoofing of an IP whose real owner was never seen."),
        ("How would you improve it?", "IPv6 support, a horizontal-scan rule, per-domain DNS query volume, reassembling TCP streams for the web rule, and learning normal traffic to set thresholds automatically."),
    ]),
]
for group, items in QA:
    H2(group)
    for q, a in items:
        story.append(KeepTogether([Paragraph(escape(q), qstyle), Paragraph(escape(a), astyle)]))

# ================================================================== 11. cheat sheet
H1("11. Cheat sheet and function index")
H2("All thresholds (from config.yaml)")
rows = [["Rule", "Severity", "Cooldown", "Thresholds"]]
for rid, rc in CFG.rules.items():
    rows.append([c(rid), rc.severity.value, f"{rc.cooldown_s:g} s",
                 escape(", ".join(f"{k} = {v}" for k, v in rc.params.items() if k != "static_bindings"))])
table(rows, [32, 22, 18, 102])
P(f"Risk: LOW 10, MEDIUM 25, HIGH 40, CRITICAL 70 points · alert at {CFG.alert_threshold} · block at "
  f"{CFG.block_threshold} · decay {CFG.decay_per_minute:g} points/minute · block lasts {CFG.block_ttl_seconds // 60} "
  f"minutes · capture filter “{CFG.bpf}” · queue {CFG.queue_size:,} packets · payload {CFG.payload_bytes} bytes.")
H2("Every function, where it is")
DESC = {
    "CaptureError": "Error type: capture could not start or has stopped.",
    "default_interface": "Name of the card with the default route (e.g. wlp0s20f3).",
    "available_interfaces": "Names of all network cards on this computer.",
    "Sniffer": "Receives packets (Scapy) and hands them to the detector thread via a queue.",
    "Sniffer.__init__": "Stores cards, BPF filter, callback; creates the queue and counters.",
    "Sniffer._enqueue": "Per packet, in Scapy's thread: count it and queue it; count a drop if full.",
    "Sniffer._work": "Detector thread: take packets from the queue, call handle_raw, survive errors.",
    "Sniffer.start": "Start the detector thread and Scapy; raise CaptureError if capture failed.",
    "Sniffer.alive": "True while Scapy's capture thread runs without error.",
    "Sniffer.error": "Why capture failed, or None.",
    "Sniffer.stop": "Stop Scapy and the detector thread.",
    "Sniffer.backlog": "Packets waiting in the queue.",
    "decode": "Scapy packet → PacketSummary (or None for non-IPv4/ARP).",
    "read_ethernet": "Copy source/destination MAC.",
    "read_arp": "Copy the ARP claim: IP psrc is at MAC hwsrc; op; asked-for IP.",
    "read_ip": "Copy source/destination IP and TTL.",
    "read_tcp": "Copy ports, flags and the start of the data.",
    "read_udp": "Copy ports; DNS question name or the data.",
    "app_data": "Application bytes after the header, padding removed, at most 1024.",
    "Severity": "LOW / MEDIUM / HIGH / CRITICAL.",
    "PacketSummary": "One decoded packet: only the fields rules need.",
    "PacketSummary.flags": "TCP flags without ECN letters E and C.",
    "PacketSummary.describe": "One readable line for the terminal.",
    "Alert": "One detection: who, what, how severe, evidence, what to block.",
    "Alert.time": "The alert time as text (ISO format).",
    "Alert.to_dict": "The alert as a dictionary (JSON for dashboard and database).",
    "ip_key": "“ip:1.2.3.4” block key.",
    "mac_key": "“mac:aa:bb:…” block key.",
    "split_key": "“ip:1.2.3.4” → (“ip”, “1.2.3.4”).",
    "event": "Wraps a message for the dashboard WebSocket.",
    "DetectionEngine": "Runs every enabled rule on every packet; cooldown.",
    "DetectionEngine.__init__": "Create one object per enabled rule.",
    "DetectionEngine.process": "Packet → all rules (isolated) → alerts that pass the cooldown.",
    "DetectionEngine._cooling_down": "True if the same alert was sent less than cooldown_s ago.",
    "DetectionEngine.forget": "Clear cooldowns of one attacker.",
    "SlidingCounter": "How many events per key in the last N seconds.",
    "SlidingCounter.add": "Add one event; return the count in the window.",
    "SlidingCounter.count": "Count in the window without adding.",
    "SlidingCounter.reset": "Forget one key.",
    "SlidingCounter.prune": "Delete keys with no recent events (memory guard).",
    "DistinctCounter": "How many different values per key in the last N seconds.",
    "DistinctCounter.add": "Add (time, value); return the number of distinct values.",
    "DistinctCounter.count": "Distinct values in the window without adding.",
    "DistinctCounter.values": "The distinct values currently in the window.",
    "DistinctCounter.reset": "Forget one key.",
    "DistinctCounter.prune": "Delete keys with no recent events (memory guard).",
    "Rule": "Base class: rule_id, attack, layer, process(), alert().",
    "Rule.process": "Each rule's check; returns [] or [Alert].",
    "Rule.alert": "Build an Alert; by default the sender is the attacker.",
    "PortScanRule": "Port scan detection.", "PortScanRule.process": "Distinct probed ports per (source, target) in 5 s.",
    "SynFloodRule": "SYN flood detection.", "SynFloodRule.process": "SYNs vs completed handshakes per service in 1 s; distributed flood.",
    "IcmpFloodRule": "Ping flood detection.", "IcmpFloodRule.process": "Echo requests per source in 1 s.",
    "PingSweepRule": "Ping sweep detection.", "PingSweepRule.process": "Distinct pinged hosts per source in 5 s.",
    "Binding": "One IP → MAC entry with last-seen time and static flag.",
    "ArpSpoofRule": "ARP spoofing detection.", "ArpSpoofRule.__init__": "Create the IP → MAC table with static bindings.",
    "ArpSpoofRule.process": "Compare each ARP claim with the table.",
    "ArpSpoofRule._bind": "Write “IP is at MAC” into the table and the MAC → IPs index.",
    "ArpSpoofRule._unindex": "Remove one IP from a MAC's entry in the index.",
    "ArpSpoofRule._make_room": "Table full: forget the learned entries silent longest (memory guard).",
    "FtpBruteForceRule": "FTP brute-force detection.", "FtpBruteForceRule.process": "“530” replies per client in 30 s; blocks the receiver.",
    "SshBruteForceRule": "SSH brute-force detection.", "SshBruteForceRule.process": "New connections to port 22 per source in 60 s.",
    "normalise": "URL-decode twice, unescape HTML, lower-case.",
    "match": "First matching signature: (attack name, matched text).",
    "WebAttackRule": "Web attack detection.", "WebAttackRule.process": "Match HTTP requests on ports 80/8080 against signatures.",
    "shannon_entropy": "Randomness of text in bits per character.",
    "DnsTunnelRule": "DNS tunnelling detection.", "DnsTunnelRule.process": "Long names or random-looking labels; reverse lookups skipped.",
    "NetGuard.handle_raw": "Entry point per packet: decode, then handle_packet.",
    "NetGuard._is_ingress": "Keep only the copy seen where the packet entered (lab).",
    "NetGuard.handle_packet": "Ingress check, traffic count, rules, responder.",
    "choose_interfaces": "-i, else lab bridges, else default card (local mode).",
    "gateway_bindings": "This computer's IP/MAC on each card → static ARP bindings.",
    "router_binding": "Local mode: router IP and MAC → static binding, whitelisted.",
    "cmd_run": "The run command: live capture with clean start and shutdown.",
    "cmd_replay": "The replay command: pcap file(s) through the same pipeline.",
}
idx = [["Function", "File and lines", "What it does"]]
for rel in [SNIF, DEC, MOD, ENG, WIN, BASE] + [R + f + ".py" for f in ("portscan", "synflood", "icmp", "arp_spoof", "bruteforce", "web_attack", "dns_tunnel")]:
    _load(rel)
    for name in NODES[rel]:
        if name.endswith("__init__") and not name.startswith(("Sniffer", "DetectionEngine", "ArpSpoofRule")):
            continue
        a_, b_ = span(rel, name)
        idx.append([c(name), f"{escape(rel.replace('netguard/', ''))}<br/>{a_}–{b_}", escape(DESC.get(name, ""))])
for rel, name in [(RT, "NetGuard.handle_raw"), (RT, "NetGuard._is_ingress"), (RT, "NetGuard.handle_packet"),
                  (MAIN, "choose_interfaces"), (MAIN, "gateway_bindings"), (MAIN, "router_binding"), (MAIN, "cmd_run"), (MAIN, "cmd_replay")]:
    _load(rel)
    a_, b_ = span(rel, name)
    idx.append([c(name), f"{escape(rel.replace('netguard/', ''))}<br/>{a_}–{b_}", escape(DESC.get(name, ""))])
missing = [r[0] for r in idx[1:] if not r[2]]
assert not missing, f"function index entries without a description: {missing}"
table(idx, [50, 46, 78])


# ================================================================== build
def on_page(canvas, doc):
    if doc.page == 1:
        return
    canvas.saveState()
    canvas.setFont("Sans", 7.5)
    canvas.setFillColor(MUTED)
    canvas.drawString(18 * mm, 10 * mm, "NetGuard · Packet capture, decoding and detection · study guide")
    canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"page {doc.page}")
    canvas.setStrokeColor(RULE)
    canvas.line(18 * mm, 13 * mm, A4[0] - 18 * mm, 13 * mm)
    canvas.restoreState()


class Doc(SimpleDocTemplate):
    def afterFlowable(self, f):
        if isinstance(f, Heading):
            self.notify("TOCEntry", (f.toc_level, f.plain, self.page))


doc = Doc(str(OUT), pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=18 * mm,
          title="NetGuard: Packet Capture, Decoding and Detection Rules (study guide)", author="Group 7",
          subject="How the capture, decoder and detection code works, in simple words")
doc.multiBuild(story, onFirstPage=on_page, onLaterPages=on_page)
print("wrote", OUT)
