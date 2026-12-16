//! Command-line handling: splitting a command line into argv with the
//! MSVCRT rules, and the `-logFile` rewrite used by `redirect_output_log`.

/// Splits a Windows command line into arguments with the rules of
/// `CommandLineToArgvW` (the MSVCRT parser):
///
/// * Space and tab separate arguments outside quotes.
/// * `2n` backslashes followed by `"` give `n` backslashes and toggle quoting.
/// * `2n+1` backslashes followed by `"` give `n` backslashes and a literal `"`.
/// * Backslashes not followed by `"` are literal.
/// * Inside quotes, `""` is a literal `"` and quoting continues.
pub fn split_args(cmd: &str) -> Vec<String> {
    let chars: Vec<char> = cmd.chars().collect();
    let n = chars.len();
    let mut args = Vec::new();
    let mut i = 0;
    loop {
        while i < n && (chars[i] == ' ' || chars[i] == '\t') {
            i += 1;
        }
        if i >= n {
            break;
        }
        let mut cur = String::new();
        let mut in_quotes = false;
        while i < n {
            let c = chars[i];
            if c == '\\' {
                let mut count = 0;
                while i < n && chars[i] == '\\' {
                    count += 1;
                    i += 1;
                }
                if i < n && chars[i] == '"' {
                    cur.extend(std::iter::repeat_n('\\', count / 2));
                    if count % 2 == 1 {
                        cur.push('"');
                    } else {
                        in_quotes = !in_quotes;
                    }
                    i += 1;
                } else {
                    cur.extend(std::iter::repeat_n('\\', count));
                }
                continue;
            }
            if c == '"' {
                if in_quotes && i + 1 < n && chars[i + 1] == '"' {
                    cur.push('"');
                    i += 2;
                    continue;
                }
                in_quotes = !in_quotes;
                i += 1;
                continue;
            }
            if !in_quotes && (c == ' ' || c == '\t') {
                break;
            }
            cur.push(c);
            i += 1;
        }
        args.push(cur);
    }
    args
}

/// Appends `-logFile "<app_dir>\output_log.txt"` to `cmd`, with the same layout
/// as the C `redirect_output_log`.
pub fn redirect_output_log(cmd: &str, app_dir: &str) -> String {
    format!("{cmd} -logFile \"{app_dir}\\output_log.txt\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_plain_and_quoted_arguments() {
        assert_eq!(split_args("a b\tc"), vec!["a", "b", "c"]);
        assert_eq!(
            split_args("\"C:\\Program Files\\G.exe\" -x \"y z\""),
            vec!["C:\\Program Files\\G.exe", "-x", "y z"]
        );
        assert_eq!(split_args("   "), Vec::<String>::new());
        assert_eq!(split_args(""), Vec::<String>::new());
    }

    #[test]
    fn backslash_rules() {
        // 2n backslashes before a quote: n backslashes, and the quote toggles quoting.
        assert_eq!(split_args(r#"a\\"b c""#), vec![r"a\b c"]);
        // 2n+1 backslashes before a quote: a literal quote.
        assert_eq!(split_args(r#"a\"b"#), vec![r#"a"b"#]);
        // Backslashes not before a quote are literal.
        assert_eq!(split_args(r"C:\a\b"), vec![r"C:\a\b"]);
    }

    #[test]
    fn doubled_quote_inside_quotes_is_literal() {
        assert_eq!(split_args(r#""a""b""#), vec![r#"a"b"#]);
    }

    #[test]
    fn redirect_appends_log_file_argument() {
        assert_eq!(
            redirect_output_log("Game.exe -batchmode", "C:\\Games\\CarX"),
            "Game.exe -batchmode -logFile \"C:\\Games\\CarX\\output_log.txt\""
        );
    }
}
