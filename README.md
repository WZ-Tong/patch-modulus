# PatchModulus

基于 GMP 加速的 Python 命令行工具，可对公开模数和密钥参数进行 1 字节 / 2 字节替换，
以推导私钥或陷门材料。

支持以下算法：

- RSA：`D`、`P/Q`
- Rabin、Goldwasser-Micali：因子分解
- Paillier：`lambda`、`mu`
- 有限域 ElGamal / Diffie-Hellman：光滑阶离散对数
- DSA / Schnorr：`y` / `g` 单字节替换到小离散对数
- ECDSA / Ed25519：公钥点单字节替换到小标量倍数

同时提供模数分解、二进制补丁以及密钥导出（PEM、DER、JWK、XML、JSON 等）。
工作流复现并扩展了原版 PatchRSA v1.3 的行为。

## 快速开始

需要 Python 3.10+（仅使用标准库）。优先加载原生 GMP（Windows 使用
`scripts/vendor/libgmp-10.dll`，其他系统使用系统 `libgmp`）；找不到时回退到
纯 Python 的 Miller-Rabin 后端。

```bash
python scripts/patch_modulus.py --version
python scripts/patch_modulus.py selftest
python scripts/patch_modulus.py algorithms

# RSA 示例（原始样本模数，字节位置 1）
python scripts/patch_modulus.py rsa search -e 10001 -n <HEX> -p 1

# 其他算法
python scripts/patch_modulus.py rabin search -n <HEX> -p 1 -m auto
python scripts/patch_modulus.py paillier search -n <HEX> -p 1 -m auto
python scripts/patch_modulus.py dsa search -P <P> -q <Q> -g <G> -Y <Y> -O y -p 1
python scripts/patch_modulus.py ecdsa search -P <SEC1_PUB> -C secp256k1 -O pub
```

默认在 stdout 输出紧凑的单行 JSON（结构稳定，便于解析）。常用默认值：候选策略
`nibble`、素数上限 `65521` 且按降序枚举、每个字节仅返回首个结果、自动推进到下一个
字节、线程数等于 CPU 核心数。可使用 `-s full` 遍历 0 到 255，`-r` 输出该字节的全部
结果，`-A off` 在当前字节无结果时停止，`-F text` 输出旧版人类可读文本。完整选项见
`--help`。

## 文档

- `SKILL.md`：agent / skill 入口，包含能力、用法与默认值。
- `references/io-contract.md`：JSON 信封、结果字段、退出码与 stderr 事件。
- `references/analysis.md`：原版 PatchRSA 逆向笔记、算法矩阵、详细选项、短别名与实现结构。
- `THIRD_PARTY_NOTICES.md`：第三方组件及许可证说明。

## 许可与注意事项

- 本项目代码采用 MIT 许可证，见 `LICENSE`。
- 仓库内置的 Windows GMP 动态库及其许可证说明见 `THIRD_PARTY_NOTICES.md` 与 `LICENSES/`。
- 不使用预置素数文件或磁盘缓存：素数在运行时现场生成，仅缓存在内存中。
- 仅用于授权的安全研究、CTF 竞赛与互操作性分析。
