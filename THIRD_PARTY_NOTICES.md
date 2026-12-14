# 第三方组件声明

## GNU MP (GMP)

- 文件：`scripts/vendor/libgmp-10.dll`
- 说明：Windows x64 预编译动态库，由程序通过 Python `ctypes` 在运行时动态加载。
  本仓库不包含 GMP 源码。
- 许可：GMP 采用 GNU LGPL v3 或更高版本（LGPLv3+）与 GNU GPL v2 或更高版本
  （GPLv2+）的双重许可。本仓库随附的该二进制副本按 LGPLv3+ 条款分发。
- 许可证文本：`LICENSES/LGPL-3.0.txt`、`LICENSES/GPL-3.0.txt`（LGPLv3 补充
  GPLv3 条款）；GMP 的 GPLv2+ 选项见 `LICENSES/GPL-2.0.txt`。
- 上游项目与源码：<https://gmplib.org/>（源码下载：<https://gmplib.org/download/gmp/>）。
- 替换方式：可通过 `PATCH_MODULUS_GMP_DLL`、`PATCHRSA_GMP_DLL` 或 `GMP_DLL_PATH`
  指定其他 `libgmp`；也可以删除该 DLL，改用系统 GMP 或纯 Python 回退后端。
