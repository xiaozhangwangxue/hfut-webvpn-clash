name: Bug Report
description: 报告连接、证书、FlClash 导入或特定校园网站兼容问题
title: "[Bug]: "
labels: ["bug"]
body:
  - type: dropdown
    id: platform
    attributes:
      label: 运行平台
      options:
        - macOS (Apple Silicon)
        - macOS (Intel)
        - CLI (macOS / Linux / Windows)
    validations:
      required: true
  - type: input
    id: client
    attributes:
      label: 使用的代理客户端及版本
      placeholder: 例如 FlClash 0.8.92 (系统代理 / TUN 模式)
  - type: textarea
    id: desc
    attributes:
      label: 问题描述与日志（注意去除个人学号、密码或 Cookie）
    validations:
      required: true
