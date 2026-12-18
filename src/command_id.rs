//! 命令 id（`command_id`）的公共契约与校验。
//!
//! 它会被当作证据库的索引键与对象路径的一段：可以宽，但不能带 `/`、空白或控制字符。
//! 中心铸号与网关/通道入口校验共用这一份规则，避免长度/字符集两处漂移。

/// 命令 id 的最大字节数。
pub const COMMAND_ID_MAX_BYTES: usize = 80;

/// `command_id` 合法性：非空、≤ [`COMMAND_ID_MAX_BYTES`] 字节、`[A-Za-z0-9_.:-]`。
pub fn valid_command_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= COMMAND_ID_MAX_BYTES
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b':' | b'-'))
}

/// 校验失败时的稳定提示（各入口复用同一句）。
pub fn command_id_error(id: &str) -> String {
    format!("invalid command_id {id:?}: 1..={COMMAND_ID_MAX_BYTES} bytes of [A-Za-z0-9_.:-]")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_the_contract_charset_and_length() {
        assert!(valid_command_id("cmd_abc-1.2:3"));
        assert!(valid_command_id(&"a".repeat(COMMAND_ID_MAX_BYTES)));
        assert!(!valid_command_id(""));
        assert!(!valid_command_id(&"a".repeat(COMMAND_ID_MAX_BYTES + 1)));
        assert!(!valid_command_id("cmd bad"));
        assert!(!valid_command_id("cmd/bad"));
    }

    #[test]
    fn error_names_the_rule() {
        let message = command_id_error("cmd/bad");
        assert!(message.contains("command_id"), "{message}");
        assert!(message.contains("80"), "{message}");
    }
}
