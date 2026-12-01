#!/usr/bin/env python3
"""
portscan_gui.py — tampilan GUI (Tkinter) untuk portscan.py.

Jalankan:
    python portscan_gui.py
    pythonw portscan_gui.py      # tanpa jendela konsol di Windows

Memakai ulang mesin pemindai dari portscan.py, jadi hasilnya konsisten
dengan versi CLI (status open / closed / filtered yang sama).
"""

from __future__ import annotations

import csv
import json
import pathlib
import queue
import socket
import threading
import time
import tkinter as tk
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from tkinter import filedialog, messagebox, ttk

import portscan as core

APP_TITLE = "Anatenass Port Scanner"
MODES = ("Port umum", "Rentang", "Kustom", "Semua (1-65535)")
ASSETS = pathlib.Path(__file__).resolve().parent / "assets"

COLOR_OPEN = "#1a7f37"
COLOR_FILTERED = "#9a6700"
COLOR_CLOSED = "#6e7781"


class ScannerApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.events: queue.Queue = queue.Queue()
        self.stop_event = threading.Event()
        self.worker: threading.Thread | None = None
        self.results: dict[int, core.PortResult] = {}
        self.total = 0
        self.done = 0
        self.started_at = 0.0
        self.host = ""
        self.ip = ""
        self.scanning = False
        self.photo: tk.PhotoImage | None = None
        self.header_logo: tk.PhotoImage | None = None

        root.title(APP_TITLE)
        root.minsize(920, 560)
        root.geometry("980x600")
        root.protocol("WM_DELETE_WINDOW", self._on_close)

        self._apply_branding()
        self._build_style()
        self._build_ui()
        self.after_id: str | None = None
        self._poll_events()

    def _on_close(self) -> None:
        self.stop_event.set()
        if self.after_id is not None:
            try:
                self.root.after_cancel(self.after_id)
            except tk.TclError:
                pass
            self.after_id = None
        self.root.destroy()

    def _apply_branding(self) -> None:
        """Ikon jendela/taskbar dan logo header dari folder assets/."""
        ico = ASSETS / "logo.ico"
        png = ASSETS / "logo.png"
        if ico.exists():
            try:
                self.root.iconbitmap(default=str(ico))
                self.root.iconbitmap(str(ico))
            except tk.TclError:
                pass
        if png.exists():
            try:
                self.photo = tk.PhotoImage(file=str(png))
                self.root.iconphoto(True, self.photo)
                self.header_logo = self.photo.subsample(8, 8)   # 512 -> 64 px
            except tk.TclError:
                self.photo = None
                self.header_logo = None

    # ------------------------------------------------------------------ UI --
    def _build_style(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("vista")
        except tk.TclError:
            pass
        style.configure("Title.TLabel", font=("Segoe UI", 16, "bold"))
        style.configure("Sub.TLabel", foreground="#57606a")
        style.configure("Stat.TLabel", font=("Segoe UI", 9, "bold"))
        style.configure("Treeview", rowheight=24, font=("Consolas", 9))
        style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"))

    def _build_ui(self) -> None:
        pad = {"padx": 12, "pady": 6}

        header = ttk.Frame(self.root)
        header.pack(fill="x", padx=14, pady=(12, 0))
        if self.header_logo is not None:
            ttk.Label(header, image=self.header_logo).pack(
                side="left", padx=(0, 14))
        titles = ttk.Frame(header)
        titles.pack(side="left", fill="x", expand=True)
        ttk.Label(titles, text=APP_TITLE, style="Title.TLabel").pack(anchor="w")
        ttk.Label(titles, text="Pemindai port TCP — default localhost",
                  style="Sub.TLabel").pack(anchor="w")

        form = ttk.LabelFrame(self.root, text="Target & opsi")
        form.pack(fill="x", padx=14, pady=(10, 6))
        form.columnconfigure(1, weight=1)

        ttk.Label(form, text="Host").grid(row=0, column=0, sticky="w", **pad)
        self.host_var = tk.StringVar(value="127.0.0.1")
        self.host_entry = ttk.Entry(form, textvariable=self.host_var)
        self.host_entry.grid(row=0, column=1, sticky="ew", **pad)
        self.host_entry.bind("<Return>", lambda _e: self.start_scan())

        ttk.Label(form, text="Port").grid(row=0, column=2, sticky="w", **pad)
        self.mode_var = tk.StringVar(value=MODES[0])
        self.mode_box = ttk.Combobox(form, textvariable=self.mode_var,
                                     values=MODES, width=16, state="readonly")
        self.mode_box.grid(row=0, column=3, sticky="w", **pad)
        self.mode_box.bind("<<ComboboxSelected>>", lambda _e: self._sync_mode())

        self.port_var = tk.StringVar(value="1-1024")
        self.port_entry = ttk.Entry(form, textvariable=self.port_var, width=22)
        self.port_entry.grid(row=0, column=4, sticky="w", **pad)
        self.port_hint = ttk.Label(form, text="", style="Sub.TLabel")
        self.port_hint.grid(row=1, column=4, sticky="w", padx=12)

        ttk.Label(form, text="Timeout (s)").grid(row=1, column=0, sticky="w", **pad)
        self.timeout_var = tk.StringVar(value="1.0")
        ttk.Spinbox(form, textvariable=self.timeout_var, from_=0.1, to=10,
                    increment=0.1, width=8).grid(row=1, column=1, sticky="w", **pad)

        ttk.Label(form, text="Thread").grid(row=1, column=2, sticky="w", **pad)
        self.threads_var = tk.StringVar(value="200")
        ttk.Spinbox(form, textvariable=self.threads_var, from_=1, to=512,
                    increment=10, width=8).grid(row=1, column=3, sticky="w", **pad)

        actions = ttk.Frame(self.root)
        actions.pack(fill="x", padx=14)
        self.btn_scan = ttk.Button(actions, text="▶  Mulai scan",
                                   command=self.start_scan, style="Accent.TButton")
        self.btn_scan.pack(side="left")
        self.btn_stop = ttk.Button(actions, text="■  Stop",
                                   command=self.stop_scan, state="disabled")
        self.btn_stop.pack(side="left", padx=(8, 0))
        ttk.Button(actions, text="Bersihkan", command=self.clear).pack(
            side="left", padx=(8, 0))

        self.show_closed_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(actions, text="Tampilkan port tertutup/tersaring",
                        variable=self.show_closed_var,
                        command=self._rebuild_tree).pack(side="left", padx=(18, 0))

        ttk.Button(actions, text="Export CSV", command=self.export_csv).pack(
            side="right")
        ttk.Button(actions, text="Export JSON", command=self.export_json).pack(
            side="right", padx=(0, 8))

        table_wrap = ttk.Frame(self.root)
        table_wrap.pack(fill="both", expand=True, padx=14, pady=(8, 0))

        columns = ("port", "state", "service", "latency", "banner")
        self.tree = ttk.Treeview(table_wrap, columns=columns, show="headings",
                                 selectmode="browse")
        headings = {"port": ("Port", 90), "state": ("Status", 90),
                    "service": ("Service", 120), "latency": ("Latency", 90),
                    "banner": ("Banner", 460)}
        for key, (label, width) in headings.items():
            anchor = "e" if key in ("port", "latency") else "w"
            self.tree.heading(key, text=label)
            self.tree.column(key, width=width, anchor=anchor,
                             stretch=(key == "banner"))
        self.tree.tag_configure("open", foreground=COLOR_OPEN)
        self.tree.tag_configure("filtered", foreground=COLOR_FILTERED)
        self.tree.tag_configure("closed", foreground=COLOR_CLOSED)

        scroll = ttk.Scrollbar(table_wrap, orient="vertical",
                               command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

        self.tree.bind("<Double-1>", self._copy_selected)
        self.tree.bind("<Control-c>", self._copy_selected)

        footer = ttk.Frame(self.root)
        footer.pack(fill="x", padx=14, pady=(8, 12))

        self.progress = ttk.Progressbar(footer, mode="determinate")
        self.progress.pack(fill="x")

        stats = ttk.Frame(footer)
        stats.pack(fill="x", pady=(6, 0))
        self.status_var = tk.StringVar(value="Siap. Tekan Mulai scan.")
        ttk.Label(stats, textvariable=self.status_var).pack(side="left")

        self.summary_var = tk.StringVar(value="")
        ttk.Label(stats, textvariable=self.summary_var,
                  style="Stat.TLabel").pack(side="right")

        self._sync_mode()

    def _sync_mode(self) -> None:
        mode = self.mode_var.get()
        if mode == "Port umum":
            self.port_entry.configure(state="disabled")
            self.port_hint.configure(text=f"{len(core.TOP_PORTS)} port yang sering terbuka")
        elif mode == "Semua (1-65535)":
            self.port_entry.configure(state="disabled")
            self.port_hint.configure(text="lambat — gunakan timeout kecil")
        else:
            self.port_entry.configure(state="normal")
            self.port_hint.configure(
                text="mis. 1-1024  atau  22,80,443,8000-8100")
            if mode == "Rentang" and "," in self.port_var.get():
                self.port_var.set("1-1024")
            elif mode == "Kustom" and "-" in self.port_var.get():
                self.port_var.set("22,80,443")

    # --------------------------------------------------------------- scan --
    def _resolve_ports(self) -> list[int]:
        mode = self.mode_var.get()
        if mode == "Port umum":
            return sorted(core.TOP_PORTS)
        if mode == "Semua (1-65535)":
            return list(range(1, 65536))
        return core.parse_ports(self.port_var.get())

    def start_scan(self) -> None:
        if self.scanning:
            return

        host = self.host_var.get().strip() or "127.0.0.1"
        try:
            ports = self._resolve_ports()
        except ValueError as exc:
            messagebox.showerror("Daftar port tidak valid", str(exc))
            return

        try:
            timeout = float(self.timeout_var.get())
            threads = int(self.threads_var.get())
        except ValueError:
            messagebox.showerror("Opsi tidak valid",
                                 "Timeout harus angka dan Thread harus bilangan bulat.")
            return
        if timeout <= 0 or threads < 1:
            messagebox.showerror("Opsi tidak valid",
                                 "Timeout harus > 0 dan Thread minimal 1.")
            return

        try:
            ip = socket.gethostbyname(host)
        except socket.gaierror as exc:
            messagebox.showerror("Host tidak ditemukan", f"{host}: {exc}")
            return

        try:
            loopback = ip_address_is_loopback(ip)
        except ValueError:
            messagebox.showerror("Alamat tidak valid", ip)
            return

        if not loopback:
            if not messagebox.askyesno(
                    "Target non-loopback",
                    f"{host} ({ip}) bukan localhost.\n\n"
                    "Hanya pindai host yang kamu miliki atau punya izin "
                    "tertulis untuk diuji. Lanjutkan?"):
                return

        self.clear(keep_status=True)
        self.host, self.ip = host, ip
        self.total = len(ports)
        self.done = 0
        self.started_at = time.perf_counter()
        self.scanning = True
        self.stop_event.clear()

        self.progress.configure(maximum=max(self.total, 1), value=0)
        self.status_var.set(f"Memindai {host} ({ip}) — {self.total} port …")
        self.summary_var.set("")
        self.btn_scan.configure(state="disabled")
        self.btn_stop.configure(state="normal")

        self.worker = threading.Thread(
            target=self._scan_worker,
            args=(ip, ports, timeout, threads, not self.show_closed_var.get()),
            daemon=True)
        self.worker.start()

    def _scan_worker(self, ip: str, ports: list[int], timeout: float,
                     threads: int, grab: bool) -> None:
        started = time.perf_counter()
        batch = max(threads * 4, 64)
        pool = ThreadPoolExecutor(max_workers=threads)
        try:
            pending = set()
            iterator = iter(ports)

            def submit_until_full() -> None:
                while len(pending) < batch:
                    try:
                        port = next(iterator)
                    except StopIteration:
                        return
                    pending.add(pool.submit(core.scan_port, ip, port,
                                            timeout, grab))

            submit_until_full()
            while pending:
                if self.stop_event.is_set():
                    break
                finished, pending = wait(pending, timeout=0.2,
                                         return_when=FIRST_COMPLETED)
                for future in finished:
                    if self.stop_event.is_set():
                        break
                    try:
                        self.events.put(("result", future.result()))
                    except Exception as exc:            # noqa: BLE001
                        self.events.put(("error", str(exc)))
                submit_until_full()
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
            self.events.put(("done", time.perf_counter() - started))

    def stop_scan(self) -> None:
        if self.scanning:
            self.stop_event.set()
            self.status_var.set("Menghentikan …")

    # ------------------------------------------------------------- events --
    def _poll_events(self) -> None:
        try:
            while True:
                kind, payload = self.events.get_nowait()
                if kind == "result":
                    self._add_result(payload)
                elif kind == "done":
                    self._finish(payload)
                elif kind == "error":
                    self.status_var.set(f"Kesalahan: {payload}")
        except queue.Empty:
            pass
        try:
            self.after_id = self.root.after(50, self._poll_events)
        except tk.TclError:          # jendela sudah ditutup
            self.after_id = None

    def _add_result(self, result: core.PortResult) -> None:
        self.results[result.port] = result
        self.done += 1
        self.progress.configure(value=self.done)

        if result.state == "open" or self.show_closed_var.get():
            self.tree.insert("", "end", iid=str(result.port), values=(
                result.port, result.state, result.service,
                f"{result.latency_ms:.1f} ms", result.banner),
                tags=(result.state,))

        if self.done % 25 == 0 or self.done == self.total:
            opened = sum(1 for r in self.results.values() if r.state == "open")
            self.summary_var.set(f"{opened} terbuka · {self.done}/{self.total} dipindai")

    def _finish(self, elapsed: float) -> None:
        self.scanning = False
        self.btn_scan.configure(state="normal")
        self.btn_stop.configure(state="disabled")
        self.progress.configure(value=self.done)

        if not self.results:
            self.status_var.set("Tidak ada hasil.")
            return

        opened = sum(1 for r in self.results.values() if r.state == "open")
        closed = sum(1 for r in self.results.values() if r.state == "closed")
        filtered = sum(1 for r in self.results.values() if r.state == "filtered")
        verb = "dihentikan" if self.stop_event.is_set() else "selesai"
        target = self.ip if self.host == self.ip else f"{self.host} ({self.ip})"

        self.status_var.set(
            f"Pemindaian {verb} — {target} · "
            f"{len(self.results)} port · {elapsed:.2f}s")
        self.summary_var.set(
            f"{opened} terbuka · {closed} tertutup · {filtered} tersaring")

        if filtered and not closed:
            self.status_var.set(
                self.status_var.get() +
                "  |  tanpa RST: naikkan timeout (mis. 2.5)")

    def _rebuild_tree(self) -> None:
        self.tree.delete(*self.tree.get_children())
        for port in sorted(self.results):
            result = self.results[port]
            if result.state == "open" or self.show_closed_var.get():
                self.tree.insert("", "end", iid=str(port), values=(
                    result.port, result.state, result.service,
                    f"{result.latency_ms:.1f} ms", result.banner),
                    tags=(result.state,))

    def _copy_selected(self, _event=None) -> None:
        selection = self.tree.selection()
        if not selection:
            return
        port = selection[0]
        self.root.clipboard_clear()
        self.root.clipboard_append(f"{self.ip}:{port}")
        self.status_var.set(f"Disalin ke clipboard: {self.ip}:{port}")

    # ------------------------------------------------------------ exports --
    def _rows(self) -> list[dict]:
        return [
            {"host": self.ip, "port": r.port, "state": r.state,
             "service": r.service, "latency_ms": r.latency_ms,
             "banner": r.banner}
            for r in sorted(self.results.values(), key=lambda x: x.port)
        ]

    def export_csv(self) -> None:
        if not self.results:
            messagebox.showinfo("Belum ada data", "Jalankan scan dulu.")
            return
        path = filedialog.asksaveasfilename(
            title="Simpan hasil sebagai CSV", defaultextension=".csv",
            initialfile="hasil-scan.csv",
            filetypes=[("CSV", "*.csv"), ("Semua file", "*.*")])
        if not path:
            return
        rows = self._rows()
        with open(path, "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
        self.status_var.set(f"CSV disimpan: {path}")

    def export_json(self) -> None:
        if not self.results:
            messagebox.showinfo("Belum ada data", "Jalankan scan dulu.")
            return
        path = filedialog.asksaveasfilename(
            title="Simpan hasil sebagai JSON", defaultextension=".json",
            initialfile="hasil-scan.json",
            filetypes=[("JSON", "*.json"), ("Semua file", "*.*")])
        if not path:
            return
        payload = {
            "host": self.host, "ip": self.ip,
            "scanned": len(self.results),
            "open": [r for r in self._rows() if r["state"] == "open"],
            "results": self._rows(),
        }
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, ensure_ascii=False)
        self.status_var.set(f"JSON disimpan: {path}")

    # ------------------------------------------------------------ helpers --
    def clear(self, keep_status: bool = False) -> None:
        if self.scanning:
            return
        self.results.clear()
        self.tree.delete(*self.tree.get_children())
        self.progress.configure(value=0, maximum=1)
        self.summary_var.set("")
        if not keep_status:
            self.status_var.set("Siap. Tekan Mulai scan.")


def ip_address_is_loopback(ip: str) -> bool:
    import ipaddress
    return ipaddress.ip_address(ip).is_loopback


def main() -> None:
    try:
        from ctypes import windll
        windll.shcore.SetProcessDpiAwareness(1)
    except Exception:                                   # noqa: BLE001
        pass
    root = tk.Tk()
    ScannerApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
