"""Portable human-readable reports; all inserted values are escaped."""
from __future__ import annotations

import html
import json


def render_html(data: dict) -> str:
    esc = lambda v: html.escape(str(v), quote=True)
    title = "DNS Move — " + str(data.get("status", data.get("phase", "report")))
    rows = []
    for row in data.get("results", []):
        rows.append("<tr>" + "".join("<td>" + esc(row.get(k, "")) + "</td>" for k in
                    ["name", "type", "server", "authority_ip", "status", "expected", "observed", "details"]) + "</tr>")
    if rows:
        body = "<table><thead><tr>" + "".join("<th>" + h + "</th>" for h in
                ["名前", "型", "NS", "IP", "判定", "期待値", "観測値", "詳細"]) + "</tr></thead><tbody>" + "".join(rows) + "</tbody></table>"
    else:
        changes = data.get("changes", [])
        body = ""
        if changes:
            body = "<h2>変更計画</h2><table><thead><tr><th>操作</th><th>名前</th><th>型</th><th>TTL</th><th>値</th></tr></thead><tbody>"
            for change in changes:
                rr = change["ResourceRecordSet"]
                body += "<tr>" + "".join("<td>" + esc(v) + "</td>" for v in
                         [change["Action"], rr["Name"], rr["Type"], rr.get("TTL", "")]) + \
                         "<td>" + "<br>".join(esc(v["Value"]) for v in rr.get("ResourceRecords", [])) + "</td></tr>"
            body += "</tbody></table>"
        if data.get("skipped"):
            body += "<h2>移行対象から除外</h2><ul>" + "".join(
                "<li>" + esc(f"{r.get('name')} / {r.get('type')}: {r.get('reason')}") + "</li>"
                for r in data["skipped"]) + "</ul>"
        for heading, key in [("競合", "conflicts"), ("確認事項", "warnings")]:
            if data.get(key):
                body += "<h2>" + heading + "</h2><ul>" + "".join("<li>" + esc(r) + "</li>" for r in data[key]) + "</ul>"
    if "source_inventory_confirmed" in data:
        body = "<p><strong>元一覧の全件確認: " + ("利用者が確認済みと申告" if data["source_inventory_confirmed"] else "未確認") + "</strong></p>" + body
    if data.get("domain"):
        body = "<h2>" + esc(data["domain"]) + "</h2>" + body
    return "<!doctype html><html lang='ja'><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>" + \
        "<title>" + esc(title) + "</title><style>body{font:15px/1.7 system-ui,sans-serif;max-width:1200px;margin:32px auto;padding:0 20px;color:#17212b}h1{font-size:26px}pre{background:#f4f6f8;padding:16px;overflow:auto}table{border-collapse:collapse;width:100%;font-size:12px}td,th{border:1px solid #d7dde3;padding:8px;text-align:left;overflow-wrap:anywhere}.notice{border-left:4px solid #a97710;background:#fff9e8;padding:12px 18px}</style>" + \
        "<h1>" + esc(title) + "</h1><p class='notice'>判定は入力された名前・型と指定したDNSサーバーの照合結果です。ゾーン全体の網羅性、DNSSEC検証、インターネット全体への切替完了、Web・メールの業務動作を保証するものではありません。</p>" + \
        "<p>" + esc(data.get("scope", "移行計画／操作記録")) + "</p>" + body + \
        "<details><summary>詳細JSON</summary><pre>" + esc(json.dumps(data, ensure_ascii=False, indent=2)) + "</pre></details></html>"
