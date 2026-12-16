//! Command-line handling: splitting a command line into argv as
//! `CommandLineToArgvW` does (`init_cmd_args` in `src/windows/config.c`), and
//! the `-logFile` rewrite used by `redirect_output_log`.

/// Splits a command line into arguments: `CommandLineToArgvW(cmd)`.
///
/// On Windows this calls the API itself, so an empty `cmd` gives the
/// executable path, as the API documents. On other hosts it is
/// [`split_args_pure`].
pub fn split_args(cmd: &str) -> Vec<String> {
    #[cfg(windows)]
    {
        crate::ffi::winconfig::command_line_to_argv(cmd)
    }
    #[cfg(not(windows))]
    {
        split_args_pure(cmd)
    }
}

/// The process's own arguments, as `init_cmd_args` gets them:
/// `CommandLineToArgvW(GetCommandLineW())`. Windows only.
#[cfg(windows)]
pub fn process_args() -> Vec<String> {
    crate::ffi::winconfig::process_args()
}

/// Pure model of `CommandLineToArgvW`, step for step:
///
/// * argv[0] has its own rule. If it starts with `"`, it runs to the next `"`
///   (backslashes are literal) and ends there, even when no space follows:
///   `"a b".exe c` gives `a b`, `.exe`, `c`. Otherwise it runs to the first
///   space or tab, quotes included. A leading space gives an empty argv[0].
/// * The other arguments are separated by spaces and tabs outside quotes.
///   `2n` backslashes before `"` give `n` backslashes and a quote mark that
///   opens or closes quoting; `2n+1` give `n` backslashes and a literal `"`.
///   Other backslashes are literal. In a run of quote marks, every third one
///   is a literal `"` (the `qcount == 3` rule).
///
/// The one input this cannot model is `""` (the whole command line empty),
/// where the API returns the executable path; here it gives no arguments.
pub fn split_args_pure(cmd: &str) -> Vec<String> {
    let s: Vec<char> = cmd.chars().collect();
    let n = s.len();
    let mut args = Vec::new();
    if n == 0 {
        return args;
    }
    let mut i = 0;
    let mut cur = String::new();
    // argv[0]
    if s[0] == '"' {
        i = 1;
        while i < n {
            let c = s[i];
            i += 1;
            if c == '"' {
                break;
            }
            cur.push(c);
        }
    } else {
        while i < n && s[i] != ' ' && s[i] != '\t' {
            cur.push(s[i]);
            i += 1;
        }
    }
    args.push(std::mem::take(&mut cur));
    while i < n && (s[i] == ' ' || s[i] == '\t') {
        i += 1;
    }
    if i >= n {
        return args;
    }

    // The remaining arguments. `cur` is the open argument.
    let mut qcount = 0u32;
    let mut bcount = 0usize;
    while i < n {
        let c = s[i];
        if (c == ' ' || c == '\t') && qcount == 0 {
            args.push(std::mem::take(&mut cur));
            bcount = 0;
            while i < n && (s[i] == ' ' || s[i] == '\t') {
                i += 1;
            }
            if i >= n {
                return args;
            }
        } else if c == '\\' {
            cur.push('\\');
            bcount += 1;
            i += 1;
        } else if c == '"' {
            if bcount.is_multiple_of(2) {
                // Half the backslashes stay; the quote is consumed.
                for _ in 0..bcount / 2 {
                    cur.pop();
                }
                qcount += 1;
            } else {
                for _ in 0..bcount / 2 + 1 {
                    cur.pop();
                }
                cur.push('"');
            }
            i += 1;
            bcount = 0;
            while i < n && s[i] == '"' {
                qcount += 1;
                if qcount == 3 {
                    cur.push('"');
                    qcount = 0;
                }
                i += 1;
            }
            if qcount == 2 {
                qcount = 0;
            }
        } else {
            cur.push(c);
            bcount = 0;
            i += 1;
        }
    }
    args.push(cur);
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

    fn both(cmd: &str) -> Vec<String> {
        let pure = split_args_pure(cmd);
        // On Windows the public function is the API; it must agree.
        if !cmd.is_empty() {
            assert_eq!(split_args(cmd), pure, "API and model disagree for {cmd:?}");
        }
        pure
    }

    #[test]
    fn splits_plain_and_quoted_arguments() {
        assert_eq!(both("a b\tc"), vec!["a", "b", "c"]);
        assert_eq!(
            both("\"C:\\Program Files\\G.exe\" -x \"y z\""),
            vec!["C:\\Program Files\\G.exe", "-x", "y z"]
        );
        assert_eq!(both("   "), vec![""]);
        assert_eq!(split_args_pure(""), Vec::<String>::new());
    }

    #[test]
    fn argv0_rules() {
        assert_eq!(both("\"C:\\Game\\\"x --doorstop-enabled false"), vec!["C:\\Game\\", "x", "--doorstop-enabled", "false"]);
        assert_eq!(both("\"a b\".exe c"), vec!["a b", ".exe", "c"]);
        assert_eq!(both("   x.exe   a\tb"), vec!["", "x.exe", "a", "b"]);
        assert_eq!(both("a\\\"b c"), vec!["a\\\"b", "c"]);
        assert_eq!(both("\"unterminated"), vec!["unterminated"]);
    }

    #[test]
    fn backslash_rules() {
        // 2n backslashes before a quote: n backslashes, and the quote toggles quoting.
        assert_eq!(both(r#"x a\\"b c""#), vec!["x", r"a\b c"]);
        // 2n+1 backslashes before a quote: a literal quote.
        assert_eq!(both(r#"x a\"b"#), vec!["x", r#"a"b"#]);
        // Backslashes not before a quote are literal.
        assert_eq!(both(r"x C:\a\b"), vec!["x", r"C:\a\b"]);
    }

    #[test]
    fn quote_runs() {
        assert_eq!(both(r#"x "a""b""#), vec!["x", r#"a"b"#]);
        assert_eq!(both(r#"x """""#), vec!["x", r#"""#]);
        assert_eq!(both(r#"x "a"""b""#), vec!["x", r#"a"b"#]);
        assert_eq!(both(r#"x """#), vec!["x", ""]);
        assert_eq!(both("x \"unterminated"), vec!["x", "unterminated"]);
    }

    #[test]
    fn redirect_appends_log_file_argument() {
        assert_eq!(
            redirect_output_log("Game.exe -batchmode", "C:\\Games\\CarX"),
            "Game.exe -batchmode -logFile \"C:\\Games\\CarX\\output_log.txt\""
        );
    }
}
