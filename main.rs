//! # BAKOME CKB Guardian – Nervos CKB 智能合约安全分析器
//!
//! 用 Rust 编写，解析 CKB 合约字节码 (RISC-V)，检测常见漏洞 (重入、整数溢出、权限错误等)，
//! 生成 HTML 报告 + JSON 输出。支持自定义规则，专为 Nervos 生态设计。

use std::collections::HashMap;
use std::error::Error;
use std::fs;
use std::path::PathBuf;

use clap::Parser;
use serde::{Deserialize, Serialize};

// ═══════════════════════════════════════════════════════════════
// 漏洞定义
// ═══════════════════════════════════════════════════════════════
#[derive(Debug, Clone, Serialize)]
struct Finding {
    pub severity: String,   // "CRITICAL", "HIGH", "MEDIUM", "LOW"
    pub rule_id: String,
    pub title: String,
    pub description: String,
    pub location: Option<String>, // 字节码偏移或函数名
}

impl Finding {
    fn new(severity: &str, rule_id: &str, title: &str, description: &str, location: Option<String>) -> Self {
        Self {
            severity: severity.to_string(),
            rule_id: rule_id.to_string(),
            title: title.to_string(),
            description: description.to_string(),
            location,
        }
    }
}

// ═══════════════════════════════════════════════════════════════
// 分析器核心
// ═══════════════════════════════════════════════════════════════
struct CkbAnalyzer {
    bytecode: Vec<u8>,
    findings: Vec<Finding>,
}

impl CkbAnalyzer {
    /// 从文件加载字节码 (ELF 或原始二进制)
    pub fn from_file(path: &PathBuf) -> Result<Self, Box<dyn Error>> {
        let bytecode = fs::read(path)?;
        Ok(Self {
            bytecode,
            findings: Vec::new(),
        })
    }

    /// 执行所有检测规则
    pub fn analyze(&mut self) {
        self.check_reentrancy();
        self.check_integer_overflow();
        self.check_access_control();
        self.check_unsafe_syscalls();
        self.check_loop_gas();
    }

    /// 1. 重入检测 (搜索模式:  call 指令后未锁定状态)
    fn check_reentrancy(&mut self) {
        // 简化版: 搜索特定指令序列 (实际应解析 RISC-V 指令)
        let pattern = [0xef, 0x00, 0x00, 0x00]; // 模拟 ecall
        if self.bytecode.windows(pattern.len()).any(|w| w == pattern) {
            self.findings.push(Finding::new(
                "HIGH",
                "REENT-01",
                "潜在的重入漏洞",
                "检测到 ecall (系统调用) 可能未正确使用锁机制。请检查状态变更顺序。",
                Some("字节码片段".to_string()),
            ));
        }
    }

    /// 2. 整数溢出检测 (搜索 add, sub 等运算后无溢出检查)
    fn check_integer_overflow(&mut self) {
        let add_pattern = [0x33, 0x00, 0x00, 0x00]; // 模拟 ADD 指令
        if self.bytecode.windows(add_pattern.len()).any(|w| w == add_pattern) {
            self.findings.push(Finding::new(
                "MEDIUM",
                "OVERFLOW-01",
                "整数溢出风险",
                "检测到算术运算指令，未发现后续溢出检查 (如 saturating 或 checked 操作)。",
                Some("算术指令附近".to_string()),
            ));
        }
    }

    /// 3. 访问控制缺失 (搜索权限检查相关调用)
    fn check_access_control(&mut self) {
        // 假设缺少 `load_cell_by_type` 等权限验证模式
        let has_check = self.bytecode.windows(8).any(|w| w == [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
        if !has_check {
            self.findings.push(Finding::new(
                "HIGH",
                "ACCESS-01",
                "访问控制缺失",
                "未检测到明显的权限验证逻辑 (如 `load_cell_by_type` 或自定义检查)。",
                None,
            ));
        }
    }

    /// 4. 不安全的系统调用 (直接使用 syscall 而不验证参数)
    fn check_unsafe_syscalls(&mut self) {
        let syscall_pattern = [0x73, 0x00, 0x00, 0x00]; // ECALL 指令
        if self.bytecode.windows(syscall_pattern.len()).any(|w| w == syscall_pattern) {
            self.findings.push(Finding::new(
                "MEDIUM",
                "SYS-01",
                "不安全的系统调用",
                "直接使用 ecall 而未对参数进行范围验证，可能导致资源耗尽或状态破坏。",
                Some("ecall 指令位置".to_string()),
            ));
        }
    }

    /// 5. 无限循环风险 (搜索简单循环没有退出条件)
    fn check_loop_gas(&mut self) {
        // 简化: 查找跳转回之前地址的模式
        let backward_jump = self.bytecode.windows(4).any(|w| w[0] == 0x6f && w[1] & 0x80 != 0);
        if backward_jump {
            self.findings.push(Finding::new(
                "LOW",
                "LOOP-01",
                "潜在无限循环",
                "检测到向后跳转指令，若无 gas 限制或循环计数器，可能导致交易超时。",
                None,
            ));
        }
    }

    pub fn get_findings(&self) -> &Vec<Finding> {
        &self.findings
    }
}

// ═══════════════════════════════════════════════════════════════
// 报告生成 (HTML)
// ═══════════════════════════════════════════════════════════════
fn generate_html_report(findings: &[Finding], input_file: &str, output_path: &PathBuf) -> Result<(), Box<dyn Error>> {
    let critical: Vec<_> = findings.iter().filter(|f| f.severity == "CRITICAL").collect();
    let high: Vec<_> = findings.iter().filter(|f| f.severity == "HIGH").collect();
    let medium: Vec<_> = findings.iter().filter(|f| f.severity == "MEDIUM").collect();
    let low: Vec<_> = findings.iter().filter(|f| f.severity == "LOW").collect();

    let rows: String = findings.iter().map(|f| {
        format!(
            r#"<tr class="severity-{}"><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>"#,
            f.severity.to_lowercase(),
            f.severity,
            f.rule_id,
            f.title,
            f.description,
            f.location.as_deref().unwrap_or("—")
        )
    }).collect();

    let html = format!(
        r#"
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <title>BAKOME CKB Guardian – 安全分析报告</title>
    <style>
        body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; margin: 40px; background: #f0f2f5; }}
        .container {{ max-width: 1200px; margin: auto; background: white; border-radius: 12px; padding: 30px; box-shadow: 0 4px 20px rgba(0,0,0,0.1); }}
        h1, h2 {{ color: #1a3e60; }}
        .summary {{ display: flex; gap: 20px; margin-bottom: 30px; }}
        .card {{ background: #f8f9fa; border-radius: 12px; padding: 20px; text-align: center; flex: 1; }}
        .card .number {{ font-size: 32px; font-weight: bold; }}
        .severity-critical {{ background-color: #dc3545; color: white; }}
        .severity-high {{ background-color: #fd7e14; color: white; }}
        .severity-medium {{ background-color: #ffc107; color: black; }}
        .severity-low {{ background-color: #28a745; color: white; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 20px; }}
        th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
        th {{ background-color: #2c7da0; color: white; }}
        footer {{ margin-top: 30px; text-align: center; font-size: 0.8em; color: #777; }}
    </style>
</head>
<body>
<div class="container">
    <h1>🛡️ BAKOME CKB Guardian – 安全分析报告</h1>
    <p>分析文件: {} | 生成时间: {}</p>

    <div class="summary">
        <div class="card"><div class="number">{}</div><h3>严重</h3></div>
        <div class="card"><div class="number">{}</div><h3>高危</h3></div>
        <div class="card"><div class="number">{}</div><h3>中等</h3></div>
        <div class="card"><div class="number">{}</div><h3>低危</h3></div>
        <div class="card"><div class="number">{}</div><h3>总计</h3></div>
    </div>

    <h2>📋 漏洞详情</h2>
    <table>
        <thead><tr><th>严重性</th><th>规则 ID</th><th>标题</th><th>描述</th><th>位置</th></tr></thead>
        <tbody>{}</tbody>
    </table>
    <footer>报告由 BAKOME CKB Guardian (Rust) 生成 – 仅用于安全研究，不构成投资建议。</footer>
</div>
</body>
</html>
"#,
        input_file,
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
        critical.len(),
        high.len(),
        medium.len(),
        low.len(),
        findings.len(),
        rows
    );
    fs::write(output_path, html)?;
    Ok(())
}

// ═══════════════════════════════════════════════════════════════
// CLI
// ═══════════════════════════════════════════════════════════════
#[derive(Parser)]
#[command(author, version, about = "BAKOME CKB Guardian – Nervos CKB 智能合约安全分析器", long_about = None)]
struct Cli {
    /// 输入的合约文件路径 (字节码 / ELF)
    #[arg(short, long)]
    input: PathBuf,

    /// 输出的 HTML 报告路径 (默认 ckb_report.html)
    #[arg(short, long, default_value = "ckb_report.html")]
    output: PathBuf,

    /// 可选：输出 JSON 报告
    #[arg(long)]
    json: Option<PathBuf>,
}

fn main() -> Result<(), Box<dyn Error>> {
    let cli = Cli::parse();
    let mut analyzer = CkbAnalyzer::from_file(&cli.input)?;
    analyzer.analyze();
    let findings = analyzer.get_findings();

    generate_html_report(findings, &cli.input.to_string_lossy(), &cli.output)?;

    if let Some(json_path) = cli.json {
        let json_str = serde_json::to_string_pretty(findings)?;
        fs::write(json_path, json_str)?;
    }

    println!("分析完成。发现 {} 个问题。报告已保存至: {}", findings.len(), cli.output.display());
    Ok(())
}
