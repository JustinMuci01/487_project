#!/usr/bin/env python3
"""
Answers two research questions from cookie_scanner.py's summary CSV.

  Q1. How are the Secure, HttpOnly and SameSite cookie attributes used?
      -> q1_attribute_counts.csv, q1_samesite_pie.png, q1_secure_httponly_bar.png
  Q2. Which sites set cookies from Disconnect-listed ("blocked") domains?
      -> q2_top30_blocked_cookies.png, q2_summary.txt (also printed)

    python analyze_cookies_q.py                         # newest cookie_reports/summary_*.csv
    python analyze_cookies_q.py summary.csv --phase before
    python analyze_cookies_q.py summary.csv --top 100 --show

Outputs go to ./results/
"""
import argparse
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

OUT_DIR = Path("results")


# ---------------------------------------------------------------- loading
def load_summary(path: Path, top: int | None):
    df = pd.read_csv(path)
    for col in ("consent_clicked", "phase2_skipped"):
        df[col] = df[col].astype(str).str.lower().eq("true")
    if top:
        df = df[pd.to_numeric(df["rank"], errors="coerce") <= top]

    failed = df[df["status"] != "ok"]
    df = df[df["status"] == "ok"].copy()
    print(f"Rows in file: {len(df) + len(failed)} | scanned OK: {len(df)} | failed: {len(failed)}")
    if len(failed):
        print("Failed / excluded sites:")
        for _, r in failed.iterrows():
            print(f"  - {r['domain']}: {str(r.get('error', ''))[:80]}")
    return df


# ---------------------------------------------------------------- Q1
def answer_q1(df, phase):
    # totals for pie and csv
    total = int(df[f"cookies_{phase}_consent"].sum())
    unset = int(df[f"samesite_unset_{phase}"].sum())
    none_ = int(df[f"samesite_none_{phase}"].sum())
    lax = int(df[f"samesite_lax_{phase}"].sum())
    strict = int(df[f"samesite_strict_{phase}"].sum())
    httponly = int(df[f"httponly_{phase}"].sum())
    secure = int(df[f"secure_{phase}"].sum())

    counts = pd.DataFrame({
        "category": ["HttpOnly", "Secure", "SameSite Unset", "SameSite Any",
                     "SameSite None", "SameSite Lax", "SameSite Strict", "Total cookies"],
        "count": [httponly, secure, unset, total - unset, none_, lax, strict, total],
    })
    counts.to_csv(OUT_DIR / "q1_attribute_counts.csv", index=False)

    print(f"\n{'=' * 60}\nQ1: Cookie attribute counts ({phase} consent, {len(df)} sites)\n{'=' * 60}")
    print(counts.to_string(index=False))

    figs = {}

    slices = {"Unset": unset, "None": none_, "Lax": lax, "Strict": strict}
    slices = {k: v for k, v in slices.items() if v > 0}
    if slices:
        fig, ax = plt.subplots(figsize=(7, 7))
        ax.pie(list(slices.values()), labels=list(slices.keys()), startangle=90,
               autopct=lambda p: f"{p:.1f}%\n({round(p * total / 100)})")
        ax.set_title(f"SameSite values across all cookies (n={total}, {phase} consent)")
        fig.tight_layout()
        figs["q1_samesite_pie"] = fig

    # total number of cookies that did / did not carry each attribute
    if total:
        labels = ["Secure", "HttpOnly"]
        with_flag = [secure, httponly]
        without = [total - v for v in with_flag] #get number without secure/httponly
        fig, ax = plt.subplots(figsize=(6, 6))
        ax.bar(labels, with_flag, color="tab:green", label="Has attribute")
        ax.bar(labels, without, bottom=with_flag, color="lightgray", label="Missing")
        for i, v in enumerate(with_flag):
            ax.text(i, v / 2, f"{v}\n({v / total * 100:.1f}%)", ha="center", va="center", fontsize=10)
            ax.text(i, v + without[i] / 2, f"{without[i]}\n({without[i] / total * 100:.1f}%)",
                    ha="center", va="center", fontsize=10)
        ax.set_ylabel("Number of cookies")
        ax.set_title("Secure Attribute Usage")
        ax.legend()
        fig.tight_layout()
        figs["q1_total_secure_httponly_bar"] = fig

        #breakdown per domain which ones did and didn't have attributes

        df2 = df.nlargest(50, f"cookies_{phase}_consent").copy()
        df2["remainder_http"] = df2[f"cookies_{phase}_consent"] - df2[f"httponly_{phase}"] 
        df2["remainder_secure"] = df2[f"cookies_{phase}_consent"] - df2[f"secure_{phase}"] 
        fig, ax = plt.subplots(figsize=(14, 6))

        #httponly flag per domain
        df2.plot(x="domain", y=[f"httponly_{phase}", "remainder_http"], kind="bar",
                stacked=True, color=["#1f77b4", "#d3d3d3"], ax=ax) 
        ax.set_ylabel("Number of cookies")
        ax.legend(["HttpOnly Flag Present", "No HttpOnly Flag"])
        plt.setp(ax.get_xticklabels(), rotation=60, ha="right")
        fig.tight_layout()
        figs["q1_httponly_per_domain_bar"] = fig

        #secure flag per domain
        fig, ax = plt.subplots(figsize=(14, 6))
        df2.plot(x="domain", y=[f"secure_{phase}", "remainder_secure"], kind="bar",
        stacked=True, color=["#1f77b4", "#d3d3d3"], ax=ax) 
        ax.set_ylabel("Number of cookies")
        ax.legend(["Secure Flag Present", "No Secure Flag"])
        plt.setp(ax.get_xticklabels(), rotation=60, ha="right")
        fig.tight_layout()
        figs["q1_secure_per_domain_bar"] = fig

    return figs


# ---------------------------------------------------------------- Q2
def answer_q2(df, phase):
    lines = []

    def emit(text=""):
        print(text)
        lines.append(text)

    n = len(df)
    emit(f"\n{'=' * 60}\nQ2: Blocked (Disconnect-listed) cookies, {n} sites\n{'=' * 60}")

    # ---- mean / median
    rows = []
    for ph in ("before", "after"):
        s = df[f"banned_{ph}_consent"]
        pos = s[s > 0]
        total_cookies = df[f"cookies_{ph}_consent"].sum()
        rows.append({
            "phase": ph,
            "mean": s.mean(), "median": s.median(), "max": s.max(),
            "sites_with_>=1": len(pos),
            "mean_(sites_with_>=1)": pos.mean() if len(pos) else np.nan,
            "median_(sites_with_>=1)": pos.median() if len(pos) else np.nan,
            "blocked_share_of_all_cookies_%": s.sum() / total_cookies * 100 if total_cookies else np.nan,
        })
    emit("Blocked cookies per site (mean/median/max over ALL sites, then over sites with at least one):")
    emit(pd.DataFrame(rows).round(1).to_string(index=False))

    # ---- sites with a consent form that set blocked cookies before consent
    # A site "had a consent form" if the after-consent phase ran (a banner was detected).
    # Caveat: with --always-rescan the phase always runs, so this over-counts.
    banner = df[~df["phase2_skipped"]]
    emit(f"\nSites with a detected consent form: {len(banner)}/{n}")
    if banner.empty:
        emit("  (none detected, so there is nothing to compare before vs after consent)")
    else:
        hit = banner[banner["banned_before_consent"] > 0] \
            .sort_values("banned_before_consent", ascending=False)
        emit(f"...of which set blocked cookies BEFORE consent was given: {len(hit)}/{len(banner)}")
        if len(hit):
            view = hit[["rank", "domain", "banned_before_consent", "cookies_before_consent",
                        "banned_after_consent"]].rename(columns={
                "banned_before_consent": "blocked_before",
                "cookies_before_consent": "total_before",
                "banned_after_consent": "blocked_after"})
            emit(view.to_string(index=False))
        clean = banner[banner["banned_before_consent"] == 0]["domain"].tolist()
        if clean:
            emit(f"Consent-form sites with NO blocked cookies before consent ({len(clean)}): "
                 + ", ".join(clean))

    (OUT_DIR / "q2_summary.txt").write_text("\n".join(lines), encoding="utf-8")

    # ---- chart: top 30 sites by blocked cookies, stacked against the site's other cookies
    blocked_col, total_col = f"banned_{phase}_consent", f"cookies_{phase}_consent"
    top = df[df[blocked_col] > 0].sort_values([blocked_col, total_col], ascending=False).head(30)
    figs = {}
    if top.empty:
        print("(No sites with blocked cookies, so no Q2 chart.)")
        return figs
    top = top.iloc[::-1]   # largest at the top of a horizontal bar chart
    blocked = top[blocked_col].to_numpy()
    other = (top[total_col] - top[blocked_col]).to_numpy()
    totals = top[total_col].to_numpy()

    fig, ax = plt.subplots(figsize=(10, max(5, 0.32 * len(top) + 1.5)))
    ax.barh(top["domain"], blocked, color="tab:red", label="Blocked (listed) cookies")
    ax.barh(top["domain"], other, left=blocked, color="lightgray", label="Other cookies")
    for i, (b, t) in enumerate(zip(blocked, totals)):
        ax.text(t + 0.3, i, f"{b} of {t} ({b / t * 100:.0f}%)" if t else "", va="center", fontsize=8)
    ax.set_xlim(0, totals.max() * 1.2)
    ax.set_xlabel("Number of cookies")
    ax.set_title(f"Top {len(top)} sites by blocked cookies, out of each site's total ({phase} consent)")
    ax.legend(loc="lower right")
    fig.tight_layout()
    figs["q2_top30_blocked_cookies"] = fig
    return figs


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="Answer the two cookie research questions")
    ap.add_argument("csv", nargs="?", help="summary CSV (default: newest in cookie_reports/)")
    ap.add_argument("--phase", choices=["before", "after"], default="after",
                    help="cookie set used for the charts and Q1 counts (default: after consent)")
    ap.add_argument("--top", type=int, default=None, help="only include rank <= N")
    ap.add_argument("--show", action="store_true", help="open plot windows as well as saving PNGs")
    args = ap.parse_args()

    if args.csv:
        path = Path(args.csv)
    else:
        found = sorted(Path("cookie_reports").glob("summary_*.csv"))
        if not found:
            raise SystemExit("No summary CSV given and none found in cookie_reports/.")
        path = found[-1]
    print(f"Reading {path}")

    df = load_summary(path, args.top)
    if df.empty:
        raise SystemExit("No successful scans to analyze.")
    OUT_DIR.mkdir(exist_ok=True)

    figs = answer_q1(df, args.phase)
    figs.update(answer_q2(df, args.phase))

    for name, fig in figs.items():
        fig.savefig(OUT_DIR / f"{name}.png", dpi=150)
    print(f"\nSaved {len(figs)} charts plus tables to {OUT_DIR.resolve()}")
    if args.show:
        plt.show()


if __name__ == "__main__":
    main()