# PatchModulus（多文件 Python + GMP，原 PatchRSA-Enhanced）

`scripts/patch_modulus.py` 是针对原程序 **PatchRSA v1.3（Nisy/PYG）** 的分析复刻与增强实现（多算法、多文件结构）。
默认使用 `scripts/vendor/libgmp-10.dll`（或系统 `libgmp`）完成大数热点运算；系统无 GMP 时自动回退纯 Python
fallback 后端（接口一致、性能较低）。

```bash
python scripts/patch_modulus.py --version
python scripts/patch_modulus.py selftest
python scripts/patch_modulus.py rsa search --e 10001 --n <HEX> --pos 1
```

> 运行环境：Python 3.10+（仅标准库）；Windows/Linux/macOS 均可，原生 GMP 优先，
> 缺失时自动使用 `gmp_fallback.py` 纯 Python 后端。可用 `PATCH_MODULUS_GMP_DLL`
> 指定 GMP 库路径；`PATCH_MODULUS_GMP_FALLBACK=1` 强制 fallback，
> `PATCH_MODULUS_REQUIRE_GMP=1` 禁止 fallback。

---

## 0. 1 字节 patch -> 私钥/陷门材料支持矩阵

| 算法 | 1 字节 patch 对象 | 得到的私钥/陷门 | 说明 |
| --- | --- | --- | --- |
| RSA | 模数 `N` | `D`（及可选 `P,Q`） | `N'` 为素数求 `D=inv(e,N'-1)`；或可分解求 `phi/lambda` |
| Rabin | 模数 `N` | `(p,q)` 因子 | 素数 `N'` 或完整分解均可作为私钥因子 |
| Paillier | 模数 `N` | `lambda, mu, g` | 素数或完整分解均可推导解密参数并自检加解密 |
| Goldwasser-Micali | 模数 `N` | 私钥因子 `(p,q)` | 要求 `N'` 为两素数乘积且 `x` 对两素数均非二次剩余 |
| ElGamal / DH | 域素数 `p` | 私钥 `x` | 需 `p'` 为素数且 `p'-1/ord(g)` 可完全分解、素因子可 BSGS 解 |
| DSA | 公钥 `y` 或生成元 `g` | 私钥 `x` | 改 1 字节 `y` 到小离散对数 `g^x`（或有界 `y^k=g'`，`x=k^-1 mod q`），有界 BSGS 求解；直接改 `p` 因需满足子群阶关系不作为通用方案 |
| DSA / Schnorr | `y` 或 `g`（另含 DLP 类） | 私钥 `x` | y 改 1 字节到小离散对数 `g^x`，g 改 1 字节到 `y^k` 得 `x=k^-1 mod q` |
| ECDSA | 公钥点 / 生成元 | 私钥标量 `d` | 在 `d*G`（或 `k*Q`）小倍数表中匹配 1 字节公钥变体；支持 secp256k1/r1/384r1/521r1 |
| Ed25519 | 公钥点 A / 基点 B | 私钥标量 `d` | 在小标量倍数表中匹配 1 字节 Ed25519 压缩公钥/基点变体 |

## 1. 原 PatchRSA 逻辑还原

目标：`PatchRSA.bndb` / `PatchRSA.exe`（PE32 x86，ATL 对话框程序，静态链接 GMP）。
界面标题为“一字节替换RSA v1.3 Nisy/PYG”，主对话框模板 `#129`，关于对话框 `#100`。

### 1.1 核心数据流

1. **输入**：`e(hex)`、`N(hex)`、`替换位置(dec)`、`new N(hex)`/`new D(hex)`，以及若干复选框。
2. **默认值**（`sub_408b80` 对话框初始化）：
   - `e = 10001`
   - `N = 7D90C4D56C0EA3E4C8D8C39772007BBAB8011334FC2F5417E2C843D014B81BAE6EEFC53E40F795D394DD1CDB5999AD6E11A0988AC49923C9D65F326484F`
     （123 个十六进制字符，最小大端字节表示 62 字节、491 bit；首字节 `07`）
   - `替换位置 = 1`（即字节索引 1，原值为 `D9`）
   - 默认勾选：“尝试小素数集分解”、“自动尝试下一字节”、“输出该字节所有结果”
3. **位置语义**：`N` 经 `mpz_export(order=1, size=1, endian=0)` 导出为最小大端字节序列，
   替换位置是**从最高位字节起的 0 基字节下标**（不是十六进制字符下标）。
   `sub_402160`/`sub_404340` 先按输入十六进制长度校验，再按 GMP 导出长度二次校验
   （`替换位置超出范围！`）。
4. **候选字节**：
   - 默认：`0..255`，跳过原字节（`0x404860` 填充表，`0x404920` 起遍历）。
   - 勾选“仅尝试半字节替换”（控件 `0x3f1`）：只尝试 30 个值：先按高半字节
     `00,10,...,F0`（排除原高半字节）拼原低半字节（15 个），再按低半字节
     `0..F`（排除原低半字节）拼原高半字节（15 个）。顺序与原程序一致。
5. **单个候选判定**（`sub_404340` 单线程 / `sub_406380` 多线程共享同一套逻辑）：
   - 用候选字节替换 `N` 的指定字节，保持其余字节不变，得到 `N'`。
   - `mpz_probab_prime_p(N', 25) > 0`（原程序 `sub_40d650`）：
     `D = e^{-1} mod (N'-1)`（`mpz_invert`），并做 RSA 关系验证
     `(19^e)^D mod N' == 19`（`sub_406c70`；最小验证函数里基数固定 19，即 `0x13`）。
   - 若 `N'` 为合数且勾选“尝试小素数集分解”（控件 `0x3f9`）：
     遍历当前素数集合中的素数 `p`（`sub_405c50`），若 `p | N'` 且 `q = N'/p` 为素数：
     `phi = (p-1)(q-1)`，`D = e^{-1} mod phi`，验证通过后记录 `new P: p`、`new Q: q`。
   - 输出日志格式（资源字符串 `0x46b640`）：
     `替换位置 %d ：%02X --> %02X\r\n`，随后 `new N: `、可选 `new P: ` / `new Q: `、
     `new D: `、`\r\n校验结果：成功！`、`\r\n\r\n`。
6. **控制选项语义**：
   - “输出该字节所有结果”（`0x3f4`）：找到成功候选后继续测完**当前字节**其余候选，
     输出当前字节全部成功结果后停止；不勾选则命中第一个成功候选即停止。
   - “自动尝试下一字节”（`0x3f5`）：当前字节无成功候选时，自动递增字节位置继续；
     若命中成功则停止（不自动后退/前进）。
   - “尝试小素数集分解”（`0x3f9`）：合数候选进入小素数分解路径。
   - “仅尝试半字节替换”（`0x3f1`）：上述 30 候选拔顺序。
   - “启用多线程”（`0x3fe`）+ 线程数（`0x3fc`，上限 CPU 数）：
     多线程通过全局任务状态与临界区 `sub_402ca0` 分发候选，工作线程 `sub_406380`；
     单线程工作线程入口 `sub_405b90` -> `sub_404340`。
   - “停止”（`0x3fa`）：置停止标志，循环退出并追加 `计算任务已停止。`。
7. **素数集合**：
   - 组合框 `0x3fb` 提供区间：`2~251`、`2~4093`、`2~65521`、`2~1048573`、`2~16777213`。
   - 切换时由 `sub_4087f0` 解析上限并启动 `sub_405360` 线程，用 `sub_405f40` 生成
     不大于上限的全部素数（埃氏筛）；启动时默认筛到 `0xff`（素数到 251，共 54 个）。
8. **“new N 求 D”模式**（复选框 `0x3ee` 切换界面，按钮 `0x3ef` “尝试分解” -> `sub_4053b0`）：
   输入 `e` 与 `new N`：
   - 若 `new N` 是（概率）素数：`D = e^{-1} mod (new N - 1)`；
   - 否则若勾选小素数分解：调用 `sub_405c50` 做小素数分解；
   - 计算后同样执行 `sub_406c70` 的 RSA 验证并输出 `new D`。
9. **其他**：`复制` 按钮（`0x3f8`）复制输出框文本；带 `GetWindowTextW`/`SetDlgItemTextW` 的
   ATL 对话框消息由 `sub_409530` 分发，实际 Win32 对话框过程在 `sub_40ae10`。

### 1.2 关键地址（Binary Ninja bndb 取证）

| 地址 | 作用 |
| --- | --- |
| `0x46bcfc` | `CMainDlg` 虚表（主对话框类） |
| `0x408b80` | 主对话框初始化（默认值、素数组合框、多线程范围、控件启用状态） |
| `0x409530` | `CMainDlg` 消息/命令分发（按钮、复选框、组合框） |
| `0x402fe0` / `0x402160` | 多线程任务准备 / 输入读取与位置校验 |
| `0x404340` | 单线程“计算”核心搜索（`0x4047b9` 调 GMP `mpz_export`，`0x4049ae` 调 `probab_prime_p`） |
| `0x406380` | 多线程工作线程核心；`0x402ca0` 为共享任务分发 |
| `0x405b90` | 单线程工作线程入口 |
| `0x405c50` | 小素数集分解求 D/P/Q |
| `0x4053b0` | “new N 求 D / 尝试分解” |
| `0x405f40` / `0x405360` | 素数筛生成 / 后台生成线程 |
| `0x406c70` | RSA 验证：`(19^e)^D mod N == 19` |
| `0x4062c0` | 生成 30 个半字节替换候选 |
| `0x40d650` | GMP 素性测试包装（`probab_prime_p`, reps=0x19） |
| `0x40c3d0` / `0x40c5f0` / `0x40bc90` | GMP `set_str` / `sizeinbase` / `export` 包装 |

### 1.3 原程序默认样本复现结果

`e=10001`、上述默认 `N`、`pos=1`、`--strategy full --prime-limit 251`（全字节候选）、小素数分解开启：
共 10 个成功候选（与原算法逐项一致）：

`13`(prime), `1E`(P=5), `57`(P=89), `6A`(P=C7), `75`(prime),
`77`(P=3), `91`(P=5), `96`(P=5), `C6`(P=11), `EE`(prime)

`selftest` 固化了这些期望值、RSA 验证关系、结构化 JSON 与 CLI 默认行为检查。

---

## 2. 性能取舍记录（为何选择 Python + ctypes GMP）

本机实测（2048-bit 模幂 / 256 个 2048-bit 候选单见证耗时）：

| 实现 | 2048-bit modpow 平均 | 备注 |
| --- | --- | --- |
| **GMP（Git 自带 `libgmp-10.dll`，ctypes）** | **~2.0 ms** | 256 候选 25 轮素性测试约 106 ms |
| CPython 3.12 内置 `int` | ~17.3 ms | 无 JIT/gmpy2/numba；纯 Python 慢约 8x |
| Rust `num-bigint` | ~28.4 ms | 纯 Rust 大数，仍慢于 CPython |
| .NET Framework `System.Numerics.BigInteger` | ~641 ms | 慢 300x 以上，不可用于 2048-bit 批量候选 |

当前环境没有 C 编译器（`gcc/clang/cl` 均缺失），但 Git 自带 64 位 `libgmp-10.dll`，
且 Python 可用 `ctypes` 零编译调用它。因此采用：
**多文件 Python CLI 负责算法/编排/导出，GMP C 库负责全部大数热点**。
`scripts/vendor/libgmp-10.dll` 随包提供，并保留环境变量/路径/系统库自动探测。

---

## 3. 增强功能

### 3.1 `search`（替代原“计算”，兼容原语义并扩展）

默认设置（`--strategy nibble` 半字节 30 候选、小素数分解、默认素数上限 `65521` 从大到小枚举、**单一结果**、自动下一字节；全字节用 `--strategy full/-s full`，多线程用 `--threads/-t`，输出该字节全部结果用 `--all-results/-r`）：

```bash
python scripts/patch_modulus.py rsa search --e 10001 --n <HEX> --pos 1
```

新增：
- 结果数量：默认找到首个成功候选即停止（单一结果）；`--all-results/-r` 输出当前字节全部成功候选（对应原“输出该字节所有结果”）；`--first-result/-f` 仅作兼容。
- 候选策略 `--strategy`：
  - `nibble`：原“仅尝试半字节替换”的 30 个候选顺序（默认）
  - `full`：0..255（原版全字节）
  - `bit`：单比特翻转（8 个）
  - `near`：按数值距离最近的候选（`--near-limit`）
  - `shuffle`：确定性洗牌（`--shuffle-seed`）
  - `custom`：自定义字节列表（`--custom-candidates 0F,1A,FF`，`dN` 表示十进制）
- 位置与扫描：
  - `--pos-endian msb|lsb`（默认 msb，与原程序一致；lsb 便于按小端字节序视角定位）
  - `--scan-all-positions`：命中后继续扫描后续位置
  - `--end-pos`：限定扫描结束位置
  - `--second-pos`：**双字节替换搜索**（同时替换两个位置，按策略生成笛卡尔组合）
  - `--max-results`
- 合数处理 `--factor-mode`：
  - `none`：只接受素数模数（原“尝试小素数集分解”未勾选）
  - `small`：原版小素数集分解（默认，`--prime-limit` 对应原组合框 251/4093/65521/1048573/16777213）
  - `pollard`：Pollard Rho（Brent 批量 gcd）
  - `pollard-p1`：Pollard p-1
  - `fermat`：Fermat 平方差分解
  - `auto`：小素数集 + Pollard Rho + Pollard p-1 + Fermat 全分解
- 素数枚举：**默认从大到小枚举**，`--prime-order desc` / `-D desc`；`-D asc` 恢复升序。无预置文件或磁盘缓存，全部现场生成：小范围（≤16,777,213）现场奇数筛为内存列表并缓存；更大范围（含 `-L 4294967295`）自动使用 `LazyPrimeSequence` 分段懒筛（按段生成、仅内存缓存），`prime_pi` 用 Lucy DP 精确计数。默认 `-L 65521`（6542 个素数）。
- 素性与验证：`--mr-rounds`（默认 25，GMP `probab_prime_p`，与原版同引擎）、
  `--verify-extra-bases`（在固定基数 19 外附加 2/3/5/... 验证）、`--use-lambda`（按 λ 而非 φ 求 D）
- 并行：`--threads N`（默认 0 = 全部 CPU 核）；候选评估并行且结果顺序确定
- 导出：
  - `--json out.json`、`--format json`
  - `--export-dir DIR --export-formats pem-pub,jwk-pub,json` 对每个结果导出密钥文件
  - `--patch-file TARGET --patch-out OUT [--patch-all] [--patch-storage-endian big|little]`
    直接把选中的结果打补丁到目标文件
- 输出：
  - 默认输出紧凑结构化 JSON（`--format json` 默认，单行无缩进/无多余空格；`legacyText` 不再写入 JSON）；`-j` 文件与导出 JSON 同样紧凑；`--format text` 仅作为可选 legacy 文本
  - 默认十六进制小写（与 GMP `mpz_get_str` 一致）；`--upper/-U` 切大写；完整 I/O 约定见 `references/io-contract.md`
  - 退出码：0=有结果，1=无结果，2=参数/运行错误

### 3.2 `calc-d`（原“new N 求 D / 尝试分解”）

```bash
python scripts/patch_modulus.py rsa calc-d --e 10001 --n <NEW_N_HEX> --factor-mode auto
```
- 素数 new N：`D = e^{-1} mod (N-1)`
- 合数 new N：按 `--factor-mode` 分解并求 D、P/Q（`small` 对应原行为）
- 同样支持 JSON / 导出

### 3.3 `factor`（独立整数分解）

```bash
python scripts/patch_modulus.py factor --n <HEX> --mode auto
python scripts/patch_modulus.py factor --n <HEX> --mode pollard --e 10001
```
- `--mode auto|pollard|pollard-p1|fermat|small|trial`
- 输出完整素因子分解（含指数）、`phi`、`lambda`；若提供 `--e` 则计算 `D`

### 3.4 `export`（密钥格式导出）

```bash
python scripts/patch_modulus.py rsa export --e 10001 --n <HEX> --p <P> --q <Q> \
  --formats pem-pub,pem-priv,jwk-pub,xml,python --out-dir out
```
支持：`pem-pub`（SPKI）、`pem-pub-pkcs1`、`pem-priv`（PKCS#8）、`pem-priv-pkcs1`、
`der-*`、`jwk-pub`、`jwk-priv`、`xml`/`xml-pub`/`xml-priv`、`python`、`c`、`hex`、`dec`、`json`。
私钥格式要求提供正确的 `--p --q`（以及可选的 `--d`，缺省时由 φ 推导）。
已用 `cryptography` 库验证导出的 PKCS#1/PKCS#8 PEM 可正常加载。

### 3.5 `gm` / `elgamal` / `dh`（新增 1 字节私钥工具）

```bash
python scripts/patch_modulus.py gm search -n <N> -x <X> -p 1 -m auto
python scripts/patch_modulus.py gm calc -n <N'> -x <X> -m auto
python scripts/patch_modulus.py elgamal search -P <P> -g <G> -Y <Y> -p 1 -m auto
python scripts/patch_modulus.py dh calc -P <P> -g <G> -Y <Y> -m auto
```
- GM：搜索 1 字节改模数得到两素数分解 `N'=pq`，并校验 `x` 对 `p,q` 均非二次剩余，输出私钥因子 `p,q`。
- ElGamal/DH：搜索 1 字节改域素数 `p'`，要求 `p'-1` 可完全分解且最大素因子不超过 `--max-factor-bits/-K`，
  用 Pohlig-Hellman + BSGS 求出私钥 `x = log_{g mod p'}(y mod p')` 并校验 `g^x ≡ y mod p'`。
- `-m/--factor-mode` 在 DLP 模块中控制的是 `p'-1`/群阶的分解方式；`-L/--prime-limit` 控制光滑界。

### 3.5.1 `dsa`（DSA 公钥 1 字节补丁）

```bash
python scripts/patch_modulus.py dsa search -P <P> -q <Q> -g <G> -Y <Y> -O y -p 1 -Z 20
python scripts/patch_modulus.py dsa calc -P <P> -q <Q> -g <G> -Y <Y> -Z 20
```
- `-O y`：在公钥 `y` 的字节中 1 字节搜索，使 `y'=g^x mod p` 且 `x < 2^Z`，输出私钥 `x`（给定 `q` 时归约到 `mod q`）。
- `-O g`：在生成元 `g` 中 1 字节搜索，使 `g'=y^k`，输出 `x=k^-1 mod q`（要求 `y=g'^x`）。
- 用 `-Z/--max-x-bits` 控制有界 BSGS 范围（默认 20）；大参数下小离散对数命中概率极低，但小参数/构造场景可解。

### 3.5.2 `schnorr` / `ecdsa` / `ed25519`（EC/EdDSA 1 字节公钥补丁）

```bash
python scripts/patch_modulus.py schnorr search -P <P> -q <Q> -g <G> -Y <Y> -O y -p 1 -Z 20
python scripts/patch_modulus.py ecdsa search -P <SEC1_PUB> -C secp256k1 -O pub -Z 12
python scripts/patch_modulus.py ecdsa search -P <SEC1_PUB> -C secp256k1 -O gen -Z 12
python scripts/patch_modulus.py ed25519 search -P <32B_PUB> -O pub -Z 12
```
- Schnorr 与 DSA 共享公钥 `y`/`g` 1 字节补丁到小离散对数，输出私钥 `x`。
- ECDSA 在 `d*G` 小倍数表（`1..2^Z-1`，支持压缩/非压缩 SEC1）中匹配 1 字节公钥变体，输出私钥标量 `d`；
  `-O gen` 时在 `k*Q` 表中匹配 1 字节生成元变体，输出 `d=k^-1 mod n`。
- Ed25519 在 `d*B`（或 `k*A`）小标量倍数表中匹配 1 字节压缩公钥/基点编码，输出私钥标量 `d`。
- 随机大曲线公钥的 1 字节变体命中极小倍数表的概率很低（主要面向构造/小参数场景），但工具路径支持 `-Z` 调整搜索范围。

### 3.6 `patch`（文件补丁）

```bash
python scripts/patch_modulus.py patch --file app.bin --n <HEX> --pos 1 --new-byte 13 --out app.patched
python scripts/patch_modulus.py patch --file app.bin --from-json result.json --result-index 1 --out app.patched
```
- 在目标文件中查找原 `N` 的最小大端字节序列（或 `--storage-endian little` 的小端序列）
- 按位置替换字节；默认校验旧字节一致（`--force` 可跳过）
- `--all` 替换全部出现位置；`--in-place` 显式允许覆盖输入文件
- 支持 `--from-json` 直接回放搜索结果（含双字节结果）

---

### 3.7 现场素数枚举（从大到小，省空间）

```bash
# 默认从 limit 向下枚举素数（仅现场生成/内存缓存，无预置文件）
python scripts/patch_modulus.py rsa search -e 10001 -n <HEX> -p 1 -L 4294967295
# 切回升序
python scripts/patch_modulus.py rsa search -e 10001 -n <HEX> -p 1 -L 4294967295 -D asc
```
- `scripts/patchcrypto/primes_live.py` 实现 `LazyPrimeSequence`：大范围按奇数窗口分段现场筛，实际扫描到哪个段才生成/缓存哪个段，仅使用内存缓存，无预置文件/磁盘缓存。
- 默认 `--prime-order desc`（`-D desc`）：从上限向下枚举，适合寻找靠近所选上限的素因子；`-D asc` 恢复原版升序。
- 极大上限下若候选因子很晚出现，遍历量仍很大；可配合 `-s nibble`、首结果、`-M` 或 Pollard/Fermat。

## 4. GMP 依赖与跨平台 fallback

- 优先加载原生 GMP（ctypes 单套绑定，跨平台探测库名与路径）：
  - Windows：`scripts/vendor/libgmp-10.dll`、Git for Windows 路径、PATH；
  - Linux：`libgmp.so.10` / `libgmp.so` 常见发行版目录，并尝试 `ctypes.util.find_library("gmp")`；
  - macOS：Homebrew/MacPorts `libgmp.dylib`，并尝试 `find_library("gmp")`；
  - 可用 `PATCH_MODULUS_GMP_DLL` / `PATCHRSA_GMP_DLL` / `GMP_DLL_PATH` 显式指定。
- 找不到原生 GMP 时自动启用 `scripts/patchcrypto/gmp_fallback.py`（纯 Python int +
  Miller-Rabin 后端，接口与 GMP 后端一致，功能可用但性能明显下降），并在 stderr
  输出警告；`PATCH_MODULUS_REQUIRE_GMP=1` 可禁止 fallback，`PATCH_MODULUS_GMP_FALLBACK=1`
  可强制 fallback（用于自测），`PATCH_MODULUS_NO_EXTERNAL_GMP=1` 可模拟原生缺失。
- Windows 版依然使用 64 位 `libgmp-10.dll`（Git for Windows / MinGW64，LGPL）；
  Linux/macOS 建议安装系统 `libgmp`（如 `apt install libgmp10`、`brew install gmp`）。
- 加载顺序：`PATCH_MODULUS_GMP_DLL` / `PATCHRSA_GMP_DLL` / `GMP_DLL_PATH` ->
  脚本目录/`vendor` -> `PATH` -> 系统常见路径（Windows Git/Linux 发行版/macOS Homebrew/MacPorts）
  -> `ctypes.util.find_library("gmp")` -> 纯 Python fallback。
- 如目标机可合法提供自己的 GMP，可优先放外部库；fallback 仅作无原生库兜底。

## 5. 多文件结构与算法扩展

```
scripts/
├── patch_modulus.py          # CLI 入口：算法级 subcommand 分发（rsa/paillier/rabin/...）
├── patchcrypto/              # 通用框架
│   ├── __init__.py           # 包初始化
│   ├── constants.py          # 工具名、版本与默认参数常量
│   ├── errors.py             # 共享异常类型
│   ├── gmp.py                # GMP 后端 facade（原生优先，失败回退纯 Python）
│   ├── _gmp_native.py        # 原生 GMP ctypes 绑定 (Mpz)
│   ├── gmp_fallback.py       # 非 GMP 环境的纯 Python fallback 后端
│   ├── numeric.py            # 素数筛、Miller-Rabin、因子算法 (Pollard/Fermat/...)
│   ├── primes_live.py        # 现场分段素数枚举（默认降序）与 prime_pi
│   ├── modulus.py            # 通用模数字节替换搜索引擎 + ModulusScheme 钩子
│   ├── keyio.py              # PEM/DER/JWK/XML/JSON/片段导出
│   ├── dlp.py                # 有限域光滑阶 DLP (Pohlig-Hellman/BSGS) 与解析/输出
│   ├── ec.py                 # 短 Weierstrass 曲线与 ECDSA 小倍数表
│   ├── ed.py                 # Ed25519 Edwards 曲线与小倍数表
│   ├── patchfile.py          # 二进制补丁（大/小端 N 存储）
│   ├── generic_commands.py   # factor / patch / export 等通用子命令
│   ├── args.py / output.py   # 共享 CLI 参数（含短名）、输出/错误处理
│   ├── cli.py                # 算法自动发现、兼容别名、main
│   └── selftest.py           # 自测
├── algorithms/
│   ├── __init__.py           # 包初始化
│   ├── rsa.py                # RSA: search / calc-d / export
│   ├── paillier.py           # Paillier: search / calc (lambda, mu, g)
│   ├── rabin.py              # Rabin: search / calc (trapdoor factors)
│   ├── gm.py                 # Goldwasser-Micali: search / calc (factors)
│   ├── elgamal.py            # ElGamal: search / calc (smooth-order x)
│   ├── dh.py                 # Diffie-Hellman: search / calc (smooth-order x)
│   ├── dsa.py                # DSA: search / calc (1-byte y/g patch -> small DLP x)
│   ├── schnorr.py            # Schnorr: search / calc (1-byte y/g patch -> small DLP x)
│   ├── ecdsa.py              # ECDSA: search (1-byte pub/gen patch -> small scalar)
│   └── ed25519.py            # Ed25519: search (1-byte pub/basepoint patch -> small scalar)
└── vendor/libgmp-10.dll
```

每个算法文件实现 `register(subparsers)` 与 `ModulusScheme`：
- `evaluate_prime(n_mpz, ctx)`：新模数为素数时的陷门推导与自检；
- `evaluate_factors(n_mpz, n_int, outcome, ctx)`：已知分解时的陷门推导与自检；
- 可选 `accept_factor_outcome(outcome, factor_mode, ctx)` 约束兼容语义
  （RSA 的 `small` 模式要求 `N'=p*q` 两个不同素数，和原程序一致）。

共享引擎 `modulus.py` 负责候选生成、素性/因子判定、并行评估与位置语义；算法模块只需提供上述钩子和各自的输出/导出格式化。

### 其他算法能否用同样思路？

可以按“公开整数参数可被字节替换且校验方依赖该参数”的家族分类：

1. **整数模数陷门类（直接适用）**：RSA 及其变体、Rabin、Paillier、OU、
   Benaloh、Damgård-Jurik、Goldwasser-Micali 等。共同点是私钥依赖模数分解
   `N=pq` 或素模数 `N` 的 `φ/λ`；把 `N` 替换为字节邻近的素数或可完全分解
   （或小素数分解）的合数，即可计算 `φ/λ` 或 `(p,q)`，再按各方案公式导出
   `d / λ / μ` 并做方案特定自检（如 Paillier 的加解密自检、Rabin 的因子完整性）。
   已在本项目中以 `paillier.py`、`rabin.py` 实现示例。
2. **有限域离散对数类（DSA/DH/ElGamal/Schnorr）**：同样可“改参数”，但目标不是
   让模数为素数，而是让群阶 `p'-1` 光滑（或存在小阶子群/可分解群阶），从而用
   Pohlig-Hellman/CRT 求离散对数。随机 1024/2048-bit 素数附近单字节替换几乎
   不可能得到光滑 `p'-1`；通常需要构造完整参数（或攻击方控制参数来源/更多字节），
   搜索目标应改为“素性 + 群阶光滑度评分”，因此宜作为独立算法文件与不同评估钩子。
3. **椭圆曲线类（ECDSA/EdDSA）**：改域素数或曲线阶会同时破坏曲线方程、基点阶
   与点有效性校验，且库通常校验参数；小群/无效曲线等属于另一类攻击，不是简单
   模数字节替换搜索。
4. **格/哈希/后量子类**：没有这种模数陷门结构，不适用。

因此架构上采用 **每个算法一个文件 + 算法级 subcommand 分发**；
整数模数族复用 `modulus.py` 搜索引擎，DLP/EC 等使用各自方案与搜索目标（`dlp.py`、`ec.py`、`ed.py`）。

### 6. 短参数别名（已有参数）

| 长参数 | 短参数 | 长参数 | 短参数 |
| --- | --- | --- | --- |
| `--e` | `-e` | `--n` | `-n` |
| `--pos` | `-p` | `--pos-endian` | `-E` |
| `--strategy` | `-s` | `--custom-candidates` | `-c` |
| `--near-limit` | `-N` | `--shuffle-seed` | `-S` |
| `--all-results` | `-r` | `--first-result`(兼容) | `-f` |
| `--auto-next on/off` | `-A` | | |
| `--scan-all-positions` | `-a` | `--end-pos` | `-Q` |
| `--second-pos` | `-B` | `--max-results` | `-M` |
| `--factor-mode` | `-m` | `--prime-limit` | `-L` |
| `--mr-rounds` | `-R` | `--threads` | `-t` |
| `--factor-timeout-ms` | `-T` | `--use-lambda` | `-l` |
| `--verify-extra-bases` | `-X` | `--json` | `-j` |
| `--format` | `-F` | `--upper` | `-U` |
| `--export-dir` | `-d` | `--export-formats` | `-x` |
| `--patch-file` | `-k` | `--patch-out` | `-o` |
| `--patch-result-index` | `-i` | `--patch-all` | `-b` |
| `--patch-force` | `-y` | `--patch-storage-endian` | `-z` |
| `--file`(patch) | `-f` | `--out` | `-o` |
| `--in-place` | `-i` | `--old-byte` | `-O` |
| `--new-byte` | `-N` | `--storage-endian` | `-s` |
| `--all` | `-a` | `--from-json` | `-J` |
| `--result-index` | `-r` | `--mode`(factor) | `-m` |
| `--timeout-ms` | `-T` | `--g`(Paillier) | `-g` |
| `--d/--p/--q`(export) | `-d/-p/-q` | `--formats`(export) | `-f` |
| `--out-dir`(export) | `-o` | `--prefix`(export) | `-x` |
| `--p`(DLP) | `-P` | `--g`(DLP) | `-g` |
| `--y`(DLP) | `-Y` | `--x`(GM) | `-x` |
| `--max-factor-bits`(DLP) | `-K` | `--max-bsgs-steps`(DLP) | `-W` |
| `--q`(DSA) | `-q` | `--patch-target`(DSA) | `-O` |
| `--max-x-bits`(DSA) | `-Z` | `--curve`(ECDSA) | `-C` |
| `--pub`(ECDSA/Ed25519) | `-P` | `--target`(EC/DSA) | `-O` |
| `--max-bits`(ECDSA/Ed25519) | `-Z` |  |  |

## 7. 自测

```bash
python scripts/patch_modulus.py selftest
```
覆盖：GMP 绑定、默认样本 10 个结果（`-s full -L 251`）及顺序/类型/P/Q/D、多线程一致性、
半字节策略候选集、calc-d 素数/合数分支、Pollard Rho / Pollard p-1 / Fermat / auto 分解、
全部导出格式、大小端文件补丁、双字节搜索、Paillier/Rabin/GM 陷门推导与自检、
ElGamal/DH 光滑阶 DLP 计算与 1 字节补丁搜索、GM 与 DSA/Schnorr y/g 1 字节公钥补丁、
ECDSA/Ed25519 小倍数表 1 字节补丁、以及原生/纯 Python fallback 后端。
