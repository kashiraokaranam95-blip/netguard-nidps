#!/bin/sh
# Web attacks (SHOULD). curl rejects raw spaces in URLs, so payloads are URL-encoded the way a
# browser would send them; NetGuard decodes them before matching (Gaps table #4).
T=http://${1:-172.16.0.66}/
curl -s -o /dev/null -w "SQLi        %{http_code}\n" -G --data-urlencode "id=1' OR 1=1--" "$T"
sleep 1.2
curl -s -o /dev/null -w "UNION      %{http_code}\n" -G --data-urlencode "cat=1 UNION SELECT username,password FROM users" "${T}products.php"
sleep 1.2
curl -s -o /dev/null -w "XSS        %{http_code}\n" -G --data-urlencode "q=<script>alert(1)</script>" "${T}search"
sleep 1.2
curl -s -o /dev/null -w "Traversal  %{http_code}\n" --path-as-is "${T}download?file=../../../../etc/passwd"
