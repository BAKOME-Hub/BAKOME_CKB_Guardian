# 🛡️ BAKOME CKB Guardian – Nervos CKB 智能合约安全分析器

**用 Rust 编写的静态安全分析工具，专为 Nervos CKB 区块链设计。检测智能合约中的重入、整数溢出、权限缺失等漏洞，生成 HTML / JSON 报告。**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.80%2B-orange)](https://www.rust-lang.org/)

---

## 🚀 快速开始

### 前置要求
- Rust 1.80+ ([安装指南](https://rustup.rs/))
- 一个 Nervos CKB 合约的字节码文件 (ELF 或原始二进制)

### 安装与运行

```bash
git clone https://github.com/BAKOME-Hub/BAKOME_CKB_Guardian.git
cd BAKOME_CKB_Guardian
cargo build --release
./target/release/ckb_guardian -i 你的合约.bin -o 报告.html./target/release/ckb_guardian -i 合约.bin --json 结果.json
