# 有限域契约验证

- 实现提交 `ccefd0e5c6e15e66f505ec2c833583d02eb152de`，工具 `k v0.2.2-1-gad64ed9-dirty (runtime 2f7840622c2e)`
- [端到端程序](../tests/e2e.k) 通过。验证范围为RFC 8032 Ed25519 纯签名验证，检查点编码、标量上界及公钥子群。实验实现，不支持 ctx、ph 或签名生成，未做独立密码审计。
- [独立判据及枚举](model.k) 生成 8 个观察值，期望为真的有 1 个，为假的有 7 个。
- 输入边界为RFC 8032 空消息，分别变更签名 4 个位置、消息、公钥和长度。
- 契约文件 SHA-256 为 `53386d8be0dc462c7dca8f69b20631f346584210e77360ef8b3a3323bd461a69`。

## 结果

```text
states: 15 generated, 8 distinct, 0 left on queue, depth 2
actions (times enabled): Done=7 Evaluate=7
VERDICT: PASS
states: 17 generated, 9 distinct, 0 left on queue, depth 2
actions (times enabled): Done=8 Evaluate=8
VERDICT: PASS
```

TLC 穷举前 N−1 和全部 N 个观察值。每个编号由 K 测试程序的循环确定。每行包含编号、独立预期、实际判定与后置条件。模型校验判定相符且后置条件成立。检查对象是实际 K 代码在有限域内的结果表，不覆盖未枚举输入、真实并发交错、编译器正确性或外部服务行为。

## 反例

在临时副本把 `    return same(scale(base, sig[32..]), add_point(r, scale(a, h)));` 改为 `    return !same(scale(base, sig[32..]), add_point(r, scale(a, h)));` 后，第 0 号观察值出现反例。预期 1，实际 0，后置条件 1。模型中反转 Observed 判断也触发 ContractHolds 违规。原始源码未被更改。

## 复核

运行 `k run tests/e2e.k` 和 `k run verification/model.k`。正式复核使用 kense 主仓库的 [验证脚本](https://github.com/kense-labs/kense/blob/main/ecosystem/verify.py) 和 dmoka/skills 的 model-check-design 工具。
