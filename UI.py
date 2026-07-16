"""
DarkShield — Python UI Launcher
CPP file path yahan change karo (sirf yeh ek line):
"""
CPP_FILE = "darkshield.cpp"      # <<< YAHAN sirf naam/path change karo
# ─────────────────────────────────────────────────────────────────────────────

import tkinter as tk
from tkinter import scrolledtext
import subprocess, threading, os, sys, queue, re

BINARY = os.path.splitext(CPP_FILE)[0] + (".exe" if sys.platform == "win32" else "")

# ── Theme ─────────────────────────────────────────────────────────────────────
BG      = "#0d1117"
BG2     = "#161b22"
BG3     = "#21262d"
BORDER  = "#30363d"
GREEN   = "#3fb950"
CYAN    = "#58a6ff"
YELLOW  = "#d29922"
RED     = "#f85149"
MAGENTA = "#bc8cff"
DIMTEXT = "#8b949e"
WHITE   = "#e6edf3"
MONO    = ("Consolas", 11)

# ── ANSI parser ───────────────────────────────────────────────────────────────
_ANSI_RE = re.compile(r'\x1b\[[0-9;]*m')

def _code_to_tag(code: str) -> str:
    inner = code[2:-1]
    p = inner.split(";")
    if inner in ("0", ""):  return "normal"
    if "31" in p:           return "red"
    if "32" in p:           return "green"
    if "33" in p:           return "yellow"
    if "34" in p:           return "blue"
    if "35" in p:           return "magenta"
    if "36" in p:           return "cyan"
    if p == ["1"]:          return "bold"
    return "normal"

def parse_ansi(text: str):
    out, cur, pos = [], "normal", 0
    for m in _ANSI_RE.finditer(text):
        if m.start() > pos:
            out.append((text[pos:m.start()], cur))
        cur = _code_to_tag(m.group())
        pos = m.end()
    if pos < len(text):
        out.append((text[pos:], cur))
    return out

def strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)

# ── Password-prompt detection ─────────────────────────────────────────────────
# FIX: "vault key" aur "confirm" bhi include kiye — ab startup pe
#      vault key prompt bhi password mode trigger karta hai.
_PW_KW = [
    "password", "passw", "confirm", "vault key",
    "new pass", "new vault"
]

def is_pw_prompt(line: str) -> bool:
    lo = strip_ansi(line).lower()
    return any(k in lo for k in _PW_KW)

# ── Prompt-end detection ──────────────────────────────────────────────────────
# C++ prompts sirf ":" pe khatam hote hain aur flush hote hain newline ke bina.
# Jab bhi line ":" se khatam ho aur koi awaited input ho, flush karo.
_PROMPT_END_RE = re.compile(r'[:>]\s*$')

def looks_like_prompt(text: str) -> bool:
    clean = strip_ansi(text)
    return bool(_PROMPT_END_RE.search(clean))

# ─────────────────────────────────────────────────────────────────────────────
class App(tk.Tk):

    def __init__(self):
        super().__init__()
        self.title("DarkShield: Secure Enterprise Password Vault System")
        self.configure(bg=BG)
        self.geometry("880x640")
        self.minsize(720, 480)

        self.process     = None
        self.q           = queue.Queue()
        self._cur_line   = ""   # current line accumulator (ANSI stripped)
        self._raw_buf    = ""   # raw output buffer for terminal
        self._in_pw      = False
        self._eye_open   = False

        self._ui()
        self._tags()
        self._start_compile()

    # ── UI ────────────────────────────────────────────────────────────────────
    def _ui(self):
        hdr = tk.Frame(self, bg=BG, pady=7)
        hdr.pack(fill="x", padx=14)
        tk.Label(hdr, text="🛡️ DarkShield", bg=BG, fg=CYAN,
                 font=("Consolas", 16, "bold")).pack(side="left")
        tk.Label(hdr, text="  Secure Enterprise Password Vault System",
                 bg=BG, fg=DIMTEXT, font=("Consolas", 10)).pack(side="left")
        self.st = tk.Label(hdr, text="● Initializing", bg=BG, fg=YELLOW,
                           font=("Consolas", 10))
        self.st.pack(side="right")

        tk.Frame(self, bg=BORDER, height=1).pack(fill="x")

        frm = tk.Frame(self, bg=BG2)
        frm.pack(fill="both", expand=True, padx=10, pady=(8,4))
        self.term = scrolledtext.ScrolledText(
            frm, bg=BG2, fg=WHITE, insertbackground=GREEN,
            font=MONO, relief="flat", bd=0, state="disabled",
            cursor="arrow", selectbackground=BG3, selectforeground=WHITE,
            wrap="word")
        self.term.pack(fill="both", expand=True, padx=4, pady=4)

        tk.Frame(self, bg=BORDER, height=1).pack(fill="x")

        row = tk.Frame(self, bg=BG, pady=8)
        row.pack(fill="x", padx=10)
        self._row = row

        self.pl = tk.Label(row, text="›", bg=BG, fg=GREEN,
                           font=("Consolas", 15, "bold"), width=2)
        self.pl.pack(side="left")

        self.ev = tk.StringVar()
        self.ent = tk.Entry(row, textvariable=self.ev,
                            bg=BG3, fg=WHITE, insertbackground=GREEN,
                            font=MONO, relief="flat", bd=5,
                            highlightthickness=1,
                            highlightcolor=CYAN, highlightbackground=BORDER)
        self.ent.pack(side="left", fill="x", expand=True)
        self.ent.bind("<Return>", lambda _: self._send())

        self.pv = tk.StringVar()
        self.pent = tk.Entry(row, textvariable=self.pv, show="●",
                             bg=BG3, fg=GREEN, insertbackground=GREEN,
                             font=MONO, relief="flat", bd=5,
                             highlightthickness=1,
                             highlightcolor=MAGENTA, highlightbackground=BORDER)
        self.pent.bind("<Return>", lambda _: self._send())

        self.eye = tk.Button(row, text="🙈", bg=BG3, fg=DIMTEXT,
                             relief="flat", bd=0, padx=4, cursor="hand2",
                             activebackground=BG3, activeforeground=WHITE,
                             command=self._eye_toggle)

        tk.Button(row, text="Send ↵", bg=BG3, fg=GREEN, relief="flat", bd=0,
                  padx=12, pady=4, cursor="hand2",
                  activebackground=BG3, activeforeground=WHITE,
                  font=("Consolas", 10, "bold"),
                  command=self._send).pack(side="right", padx=(6,0))

        self.ent.focus_set()

    def _eye_toggle(self):
        self._eye_open = not self._eye_open
        self.pent.config(show="" if self._eye_open else "●")
        self.eye.config(text="👁" if self._eye_open else "🙈")

    # ── Tags ──────────────────────────────────────────────────────────────────
    def _tags(self):
        t = self.term
        t.tag_config("normal",  foreground=WHITE)
        t.tag_config("red",     foreground=RED)
        t.tag_config("green",   foreground=GREEN)
        t.tag_config("yellow",  foreground=YELLOW)
        t.tag_config("cyan",    foreground=CYAN)
        t.tag_config("magenta", foreground=MAGENTA)
        t.tag_config("blue",    foreground="#79c0ff")
        t.tag_config("bold",    foreground=WHITE, font=("Consolas",11,"bold"))
        t.tag_config("dim",     foreground=DIMTEXT)
        t.tag_config("epw",     foreground=MAGENTA, font=("Consolas",11,"italic"))
        t.tag_config("etx",     foreground=DIMTEXT,  font=("Consolas",11,"italic"))

    # ── Compile ───────────────────────────────────────────────────────────────
    def _start_compile(self):
        if not os.path.exists(CPP_FILE):
            self._put(f"[ERROR] File not found: {CPP_FILE}\n", "red")
            self._put("CPP_FILE variable check karo.\n", "yellow")
            self._status("File not found", RED); return
        self._status("● Compiling…", YELLOW)
        self._put(f"Compiling {CPP_FILE} → {BINARY} …\n", "dim")
        threading.Thread(target=self._compile, daemon=True).start()

    def _compile(self):
        try:
            r = subprocess.run(["g++", "-std=c++17", "-O2", "-o", BINARY, CPP_FILE],
                               capture_output=True, text=True)
            if r.returncode != 0:
                self.after(0, self._put, f"Compile Error:\n{r.stderr}\n", "red")
                self.after(0, self._status, "Compile failed", RED)
            else:
                self.after(0, self._put, "Compiled OK! Launching…\n\n", "green")
                self.after(0, self._status, "● Running", GREEN)
                self.after(80, self._launch)
        except FileNotFoundError:
            self.after(0, self._put, "[ERROR] g++ not found.\n", "red")
            self.after(0, self._status, "g++ missing", RED)

    # ── Launch ────────────────────────────────────────────────────────────────
    def _launch(self):
        try:
            cwd = os.path.dirname(os.path.abspath(BINARY)) or "."
            self.process = subprocess.Popen(
                [os.path.abspath(BINARY)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                bufsize=0, cwd=cwd)
        except Exception as ex:
            self._put(f"Launch error: {ex}\n", "red"); return
        threading.Thread(target=self._reader, daemon=True).start()
        self.after(20, self._poll)

    def _reader(self):
        fd = self.process.stdout
        while True:
            b = fd.read(1)
            if not b:
                self.q.put(None); break
            self.q.put(b)

    # ── Poll ──────────────────────────────────────────────────────────────────
    def _poll(self):
        try:
            for _ in range(500):
                item = self.q.get_nowait()
                if item is None:
                    self._flush_buf()
                    self._put("\n[Process exited]\n", "dim")
                    self._status("● Stopped", RED); return
                ch = item.decode("utf-8", errors="replace")
                self._handle(ch)
        except queue.Empty:
            # FIX: poll ke end mein bhi flush karo taaki incomplete
            # prompts (bina newline ke) display ho jayein.
            self._flush_buf()
        self.after(20, self._poll)

    def _handle(self, ch: str):
        # raw buffer mein daalo (terminal display ke liye)
        self._raw_buf += ch

        if ch == "\n":
            # line complete — terminal mein flush, state reset
            self._flush_buf()
            # FIX: newline ke baad pw_mode OFF — superadmin ne galat
            # password diya toh "Incorrect" message ke baad normal mode.
            # Lekin sirf tab off karo jab abhi pw mode mein hain.
            # Password prompts ke baad wala newline — mode off nahi karna
            # because C++ turant next prompt bhejta hai.
            # Isliye hum mode sirf tab off karte hain jab line
            # clearly non-prompt hai.
            self._cur_line = ""
        else:
            self._cur_line += strip_ansi(ch)
            # FIX: Jaise hi ":" mile aur current accumulated line
            # ek password prompt lag rahi ho, turant pw mode on karo
            # aur buffer flush karo — newline ka wait mat karo.
            if ch == ":" or ch == " ":
                self._check_prompt_trigger()

    def _check_prompt_trigger(self):
        """
        Current line ko check karo — agar yeh password prompt hai
        toh buffer flush karke pw mode on karo.
        FIX: Pehle sirf newline pe check hota tha; ab ":" ke baad
        bhi check hota hai taaki C++ ke flush-without-newline prompts
        bhi pakad mein aayein.
        """
        line = self._cur_line
        if not line:
            return

        if is_pw_prompt(line) and looks_like_prompt(line):
            self._flush_buf()
            if not self._in_pw:
                self._pw_mode(True)
        elif looks_like_prompt(line) and not is_pw_prompt(line):
            # Normal prompt (e.g. "Enter choice:") — sirf flush karo
            self._flush_buf()
            if self._in_pw:
                self._pw_mode(False)

    # ── Write raw buffer to terminal ─────────────────────────────────────────
    def _flush_buf(self):
        if not self._raw_buf:
            return
        text = self._raw_buf
        self._raw_buf = ""
        self.term.config(state="normal")
        for chunk, tag in parse_ansi(text):
            self.term.insert("end", chunk, tag)
        self.term.see("end")
        self.term.config(state="disabled")

    # ── Mode switch ───────────────────────────────────────────────────────────
    def _pw_mode(self, on: bool):
        if on == self._in_pw:
            return
        self._in_pw = on
        if on:
            self.ent.pack_forget()
            if not self.pent.winfo_ismapped():
                self.pent.pack(side="left", fill="x", expand=True)
                self.eye.pack(side="left", padx=(3,0))
            self._eye_open = False
            self.pent.config(show="●")
            self.eye.config(text="🙈")
            self.pv.set("")
            self.pent.focus_set()
            self.pl.config(fg=MAGENTA)
        else:
            self.pent.pack_forget()
            self.eye.pack_forget()
            if not self.ent.winfo_ismapped():
                self.ent.pack(side="left", fill="x", expand=True)
            self.pv.set("")
            self.ev.set("")
            self.ent.focus_set()
            self.pl.config(fg=GREEN)

    # ── Send ──────────────────────────────────────────────────────────────────
    def _send(self):
        if not self.process or self.process.poll() is not None:
            return
        if self._in_pw:
            text = self.pv.get()
            self._put("●" * len(text) + "\n", "epw")
            self.pv.set("")
            # FIX: send ke baad pw_mode off karo — next prompt
            # aane pe wापस on ho jayega agar zaroorat hui.
            self._pw_mode(False)
            self._cur_line = ""
        else:
            text = self.ev.get()
            self._put(text + "\n", "etx")
            self.ev.set("")
        try:
            self.process.stdin.write((text + "\n").encode())
            self.process.stdin.flush()
        except Exception as ex:
            self._put(f"[Send error: {ex}]\n", "red")

    # ── Helpers ───────────────────────────────────────────────────────────────
    def _put(self, text: str, tag: str = "normal"):
        self.term.config(state="normal")
        self.term.insert("end", text, tag)
        self.term.see("end")
        self.term.config(state="disabled")

    def _status(self, text, color=WHITE):
        self.st.config(text=text, fg=color)

    def on_close(self):
        if self.process and self.process.poll() is None:
            try: self.process.terminate()
            except: pass
        self.destroy()

# ─────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    app = App()
    app.protocol("WM_DELETE_WINDOW", app.on_close)
    app.mainloop()
