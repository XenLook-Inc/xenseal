//! `xenseal` — post-quantum file signatures from the command line.

// Doc comments below double as `--help` text, where plain URLs are wanted.
#![allow(rustdoc::bare_urls)]

use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anstream::{eprintln, println};
use anstyle::{AnsiColor, Style};
use clap::{Parser, Subcommand};
use xenseal::{KeyPair, PublicKey, Seal, SealError, SealOptions, TimestampStatus};

mod exp;
use exp::ExpArgs;

const SEAL_SUFFIX: &str = ".xenseal.json";
const KEY_FILE: &str = "xenseal.key";
const PUB_FILE: &str = "xenseal.pub";
const MIN_PASSPHRASE: usize = 8;

/// Post-quantum file signatures (ML-DSA-65 + Ed25519, RFC 10073).
///
/// Quick start:
///   xenseal keygen                       create your key pair (once)
///   xenseal sign report.pdf              writes report.pdf.xenseal.json
///   xenseal verify report.pdf -p alice.pub
#[derive(Parser)]
#[command(name = "xenseal", version, about, long_about = None, verbatim_doc_comment)]
#[command(propagate_version = true, arg_required_else_help = true)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a key pair: a passphrase-protected secret key and a public key to share.
    Keygen {
        /// Directory for the key files [default: $XENSEAL_HOME or ~/.xenseal]
        #[arg(short, long, value_name = "DIR")]
        dir: Option<PathBuf>,
        /// Store the secret key without a passphrase (not recommended)
        #[arg(long)]
        no_passphrase: bool,
        /// Replace existing key files
        #[arg(long)]
        force: bool,
        #[command(flatten)]
        exp: ExpArgs,
    },
    /// Sign one or more files; each gets a FILE.xenseal.json seal next to it.
    Sign {
        /// Files to sign
        #[arg(required = true, value_name = "FILE")]
        files: Vec<PathBuf>,
        /// Secret key file [default: ~/.xenseal/xenseal.key]
        #[arg(short = 'k', long, value_name = "KEY")]
        key: Option<PathBuf>,
        /// Write the seal here instead of FILE.xenseal.json (one file only)
        #[arg(short, long, value_name = "SEAL")]
        output: Option<PathBuf>,
        /// Media type to record, e.g. application/pdf
        #[arg(long, value_name = "TYPE")]
        media_type: Option<String>,
        /// Do not record the file name in the seal
        #[arg(long)]
        no_name: bool,
        /// Replace existing seals
        #[arg(long)]
        force: bool,
        #[command(flatten)]
        exp: ExpArgs,
    },
    /// Check a file against its seal and a public key.
    Verify {
        /// The signed file
        #[arg(value_name = "FILE")]
        file: PathBuf,
        /// Signer's public key (.pub) [default: your own key]
        #[arg(short = 'p', long = "pub", value_name = "PUBKEY")]
        public: Option<PathBuf>,
        /// Seal file [default: FILE.xenseal.json]
        #[arg(short, long, value_name = "SEAL")]
        seal: Option<PathBuf>,
        /// Print only errors; use the exit code (0 valid, 1 invalid)
        #[arg(short, long)]
        quiet: bool,
    },
    /// Show what a seal claims, without checking it.
    Inspect {
        /// Seal file, or the signed file (its FILE.xenseal.json is used)
        #[arg(value_name = "SEAL")]
        seal: PathBuf,
    },
    /// Print your public key and its fingerprint.
    Pubkey {
        /// Secret or public key file [default: ~/.xenseal/xenseal.pub]
        #[arg(value_name = "KEY")]
        key: Option<PathBuf>,
        #[command(flatten)]
        exp: ExpArgs,
    },
    /// Add a trusted RFC 3161 timestamp to a seal.
    ///
    /// Online:   xenseal timestamp report.pdf --tsa https://freetsa.org/tsr
    /// Offline:  xenseal timestamp report.pdf --request req.tsq
    ///           curl -H 'Content-Type: application/timestamp-query' \
    ///                --data-binary @req.tsq https://freetsa.org/tsr -o resp.tsr
    ///           xenseal timestamp report.pdf --response resp.tsr
    #[command(verbatim_doc_comment)]
    Timestamp {
        /// Seal file, or the signed file (its FILE.xenseal.json is used)
        #[arg(value_name = "SEAL")]
        seal: PathBuf,
        /// Time-stamping authority URL (only the seal's hash is sent)
        #[arg(long, value_name = "URL", conflicts_with_all = ["request", "response"])]
        tsa: Option<String>,
        /// Write an RFC 3161 request to this file and stop
        #[arg(long, value_name = "TSQ", conflicts_with = "response")]
        request: Option<PathBuf>,
        /// Attach the token from this RFC 3161 response file
        #[arg(long, value_name = "TSR")]
        response: Option<PathBuf>,
    },
}

/// A failure that should be shown to the user.
struct Fail {
    msg: String,
    hint: Option<String>,
    /// Exit code: 1 = verification failed, 2 = usage or I/O problem.
    code: u8,
}

impl Fail {
    fn new(msg: impl Into<String>) -> Self {
        Self {
            msg: msg.into(),
            hint: None,
            code: 2,
        }
    }
    fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }
}

type Res<T = ()> = Result<T, Fail>;

/// A secret key: the standard suite, or (experimental builds) a HAETAE one.
enum Secret {
    Std(KeyPair),
    #[cfg(feature = "kpqc-experimental")]
    Exp(xenseal::kpqc::KeyPair),
}

impl Secret {
    fn public_key(&self) -> Public {
        match self {
            Self::Std(k) => Public::Std(k.public_key()),
            #[cfg(feature = "kpqc-experimental")]
            Self::Exp(k) => Public::Exp(k.public_key()),
        }
    }

    fn sign<R: io::Read>(&self, reader: R, opts: SealOptions) -> Result<Seal, SealError> {
        match self {
            Self::Std(k) => Seal::sign_reader(k, reader, opts),
            #[cfg(feature = "kpqc-experimental")]
            Self::Exp(k) => Seal::sign_reader_kpqc(k, reader, opts),
        }
    }
}

/// A public key of either kind.
enum Public {
    Std(PublicKey),
    #[cfg(feature = "kpqc-experimental")]
    Exp(xenseal::kpqc::PublicKey),
}

impl Public {
    fn fingerprint(&self) -> String {
        match self {
            Self::Std(k) => k.fingerprint(),
            #[cfg(feature = "kpqc-experimental")]
            Self::Exp(k) => k.fingerprint(),
        }
    }

    fn to_pem(&self) -> String {
        match self {
            Self::Std(k) => k.to_pem(),
            #[cfg(feature = "kpqc-experimental")]
            Self::Exp(k) => k.to_pem(),
        }
    }

    fn suite(&self) -> Option<exp::Suite> {
        match self {
            Self::Std(_) => None,
            #[cfg(feature = "kpqc-experimental")]
            Self::Exp(k) => Some(k.suite()),
        }
    }

    fn verify<R: io::Read>(&self, seal: &Seal, reader: R) -> Result<(), SealError> {
        match self {
            Self::Std(k) => seal.verify_reader(k, reader),
            #[cfg(feature = "kpqc-experimental")]
            Self::Exp(k) => seal.verify_reader_kpqc(k, reader),
        }
    }
}

/// The experimental suite a seal was made with, if any.
fn seal_suite(_seal: &Seal) -> Option<exp::Suite> {
    #[cfg(feature = "kpqc-experimental")]
    {
        _seal.kpqc_suite()
    }
    #[cfg(not(feature = "kpqc-experimental"))]
    {
        None
    }
}

fn key_file(suite: Option<exp::Suite>) -> String {
    match suite {
        None => KEY_FILE.to_string(),
        Some(_) => format!("{}.key", exp::file_stem(suite)),
    }
}

fn pub_file(suite: Option<exp::Suite>) -> String {
    match suite {
        None => PUB_FILE.to_string(),
        Some(_) => format!("{}.pub", exp::file_stem(suite)),
    }
}

const OK: Style = AnsiColor::Green.on_default().bold();
const BAD: Style = AnsiColor::Red.on_default().bold();
const WARN: Style = AnsiColor::Yellow.on_default();
const DIM: Style = Style::new().dimmed();
const BOLD: Style = Style::new().bold();

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.cmd {
        Cmd::Keygen {
            dir,
            no_passphrase,
            force,
            exp,
        } => keygen(dir, no_passphrase, force, exp.suite()),
        Cmd::Sign {
            files,
            key,
            output,
            media_type,
            no_name,
            force,
            exp,
        } => sign(files, key, output, media_type, no_name, force, &exp),
        Cmd::Verify {
            file,
            public,
            seal,
            quiet,
        } => verify(&file, public, seal, quiet),
        Cmd::Inspect { seal } => inspect(&seal),
        Cmd::Pubkey { key, exp } => pubkey(key, &exp),
        Cmd::Timestamp {
            seal,
            tsa,
            request,
            response,
        } => timestamp(&seal, tsa, request, response),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(f) => {
            eprintln!("{BAD}error:{BAD:#} {}", f.msg);
            if let Some(h) = f.hint {
                eprintln!("{DIM}  hint: {h}{DIM:#}");
            }
            ExitCode::from(f.code)
        }
    }
}

// ---------------------------------------------------------------- keygen

fn keygen(
    dir: Option<PathBuf>,
    no_passphrase: bool,
    force: bool,
    suite: Option<exp::Suite>,
) -> Res {
    let dir = match dir {
        Some(d) => d,
        None => home_dir()?,
    };
    let key_path = dir.join(key_file(suite));
    let pub_path = dir.join(pub_file(suite));
    if !force {
        for p in [&key_path, &pub_path] {
            if p.exists() {
                return Err(Fail::new(format!("{} already exists", p.display()))
                    .hint("use --force to replace it (the old key is lost), or --dir for another location"));
            }
        }
    }
    let keys = generate(suite)?;
    let secret_pem = if no_passphrase {
        plain_secret_pem(&keys)
    } else {
        let pw = new_passphrase()?;
        eprint_status("Encrypting key (scrypt, a second or two)…");
        encrypted_secret_pem(&keys, pw.as_bytes())?
    };
    fs::create_dir_all(&dir).map_err(|e| io_fail(&dir, e))?;
    write_secret(&key_path, secret_pem.as_bytes())?;
    let public = keys.public_key();
    fs::write(&pub_path, public.to_pem()).map_err(|e| io_fail(&pub_path, e))?;

    let fp = public.fingerprint();
    println!();
    println!("  {OK}✓ Key pair created{OK:#}");
    println!("  {DIM}──────────────────────────────────────────────{DIM:#}");
    if suite.is_some() {
        row("Algorithm", &exp::algorithm(suite));
        row(
            "",
            &format!("{WARN}for testing only · verifiers need an experimental build{WARN:#}"),
        );
    }
    row("Secret key", &format!("{}", key_path.display()));
    row(
        "",
        if no_passphrase {
            "not encrypted — keep this file private"
        } else {
            "encrypted with your passphrase · never share"
        },
    );
    row("Public key", &format!("{}", pub_path.display()));
    row("", "share this file so others can verify you");
    row("Fingerprint", &group_hex(&fp));
    println!();
    if suite.is_some() {
        println!(
            "  {DIM}Next:{DIM:#}  xenseal sign -k {} <file>",
            key_path.display()
        );
    } else {
        println!("  {DIM}Next:{DIM:#}  xenseal sign <file>");
    }
    println!();
    Ok(())
}

fn generate(suite: Option<exp::Suite>) -> Res<Secret> {
    match suite {
        None => KeyPair::generate()
            .map(Secret::Std)
            .map_err(|e| Fail::new(e.to_string())),
        #[cfg(feature = "kpqc-experimental")]
        Some(s) => xenseal::kpqc::KeyPair::generate(s)
            .map(Secret::Exp)
            .map_err(|e| Fail::new(e.to_string())),
        #[cfg(not(feature = "kpqc-experimental"))]
        Some(s) => match s {},
    }
}

fn plain_secret_pem(keys: &Secret) -> String {
    match keys {
        Secret::Std(k) => k.to_pkcs8_pem().to_string(),
        #[cfg(feature = "kpqc-experimental")]
        Secret::Exp(k) => k.to_pem().to_string(),
    }
}

fn encrypted_secret_pem(keys: &Secret, pw: &[u8]) -> Res<String> {
    match keys {
        Secret::Std(k) => k.to_encrypted_pkcs8_pem(pw),
        #[cfg(feature = "kpqc-experimental")]
        Secret::Exp(k) => k.to_encrypted_pem(pw),
    }
    .map_err(|e| Fail::new(e.to_string()))
}

fn new_passphrase() -> Res<String> {
    if let Ok(pw) = std::env::var("XENSEAL_PASSPHRASE") {
        return Ok(pw);
    }
    loop {
        let a = prompt_password("New passphrase: ")?;
        if a.chars().count() < MIN_PASSPHRASE {
            eprintln!("{WARN}  Use at least {MIN_PASSPHRASE} characters.{WARN:#}");
            continue;
        }
        let b = prompt_password("Repeat passphrase: ")?;
        if a == b {
            return Ok(a);
        }
        eprintln!("{WARN}  The passphrases differ. Try again.{WARN:#}");
    }
}

fn prompt_password(prompt: &str) -> Res<String> {
    rpassword::prompt_password(prompt).map_err(|e| {
        Fail::new(format!("cannot read the passphrase: {e}"))
            .hint("set XENSEAL_PASSPHRASE when no terminal is available")
    })
}

#[cfg(unix)]
fn write_secret(path: &Path, data: &[u8]) -> Res {
    use std::os::unix::fs::OpenOptionsExt;
    let _ = fs::remove_file(path);
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| io_fail(path, e))?;
    f.write_all(data).map_err(|e| io_fail(path, e))
}

#[cfg(not(unix))]
fn write_secret(path: &Path, data: &[u8]) -> Res {
    fs::write(path, data).map_err(|e| io_fail(path, e))
}

// ---------------------------------------------------------------- sign

fn sign(
    files: Vec<PathBuf>,
    key: Option<PathBuf>,
    output: Option<PathBuf>,
    media_type: Option<String>,
    no_name: bool,
    force: bool,
    exp: &ExpArgs,
) -> Res {
    if output.is_some() && files.len() != 1 {
        return Err(Fail::new("--output works with exactly one file"));
    }
    // Check every target before asking for the passphrase.
    let mut jobs = Vec::new();
    for file in &files {
        if !file.is_file() {
            return Err(Fail::new(format!("{} is not a file", file.display())));
        }
        let out = output.clone().unwrap_or_else(|| seal_path_for(file));
        if out.exists() && !force {
            return Err(Fail::new(format!("{} already exists", out.display()))
                .hint("use --force to replace it"));
        }
        jobs.push((file, out));
    }
    let keys = load_secret_key(key, exp)?;
    let fp = keys.public_key().fingerprint();
    for (file, out) in jobs {
        let mut opts = SealOptions::new();
        if !no_name {
            if let Some(n) = file.file_name().and_then(|n| n.to_str()) {
                opts = opts.name(n);
            }
        }
        if let Some(mt) = &media_type {
            opts = opts.media_type(mt.clone());
        }
        let reader = fs::File::open(file).map_err(|e| io_fail(file, e))?;
        let seal = keys
            .sign(io::BufReader::new(reader), opts)
            .map_err(|e| Fail::new(format!("{}: {e}", file.display())))?;
        fs::write(&out, seal.to_json() + "\n").map_err(|e| io_fail(&out, e))?;
        println!(
            "  {OK}✓ Signed{OK:#}  {BOLD}{}{BOLD:#}  {DIM}→ {}  ({}){DIM:#}",
            file.display(),
            out.display(),
            human_size(seal.content_length())
        );
    }
    println!("  {DIM}Signer {}{DIM:#}", group_hex(&fp));
    Ok(())
}

fn load_secret_key(key: Option<PathBuf>, exp: &ExpArgs) -> Res<Secret> {
    let wanted = exp.suite();
    let (path, default) = match key {
        Some(k) => (k, false),
        None => (home_dir()?.join(key_file(wanted)), true),
    };
    let pem = fs::read_to_string(&path).map_err(|e| {
        let f = io_fail(&path, e);
        if default {
            f.hint(if wanted.is_some() {
                "create that key pair first: xenseal keygen --suite <SUITE>"
            } else {
                "create a key pair first: xenseal keygen"
            })
        } else {
            f
        }
    })?;
    let keys = parse_secret_key(&path, &pem)?;
    let found = keys.public_key().suite();
    if exp.given() && suite_name(found) != suite_name(wanted) {
        return Err(Fail::new(format!(
            "{} is a {} key, not the --suite asked for",
            path.display(),
            exp::algorithm(found)
        )));
    }
    Ok(keys)
}

fn suite_name(s: Option<exp::Suite>) -> String {
    exp::algorithm(s)
}

fn parse_secret_key(path: &Path, pem: &str) -> Res<Secret> {
    #[cfg(feature = "kpqc-experimental")]
    {
        use xenseal::kpqc::keyfile;
        match keyfile::pem_label(pem).as_deref() {
            Some(keyfile::ENCRYPTED_PRIVATE_KEY_LABEL) => {
                return with_passphrase(path, |pw| {
                    xenseal::kpqc::KeyPair::from_encrypted_pem(pem, pw)
                })
                .map(Secret::Exp)
            }
            Some(keyfile::PRIVATE_KEY_LABEL) => {
                return xenseal::kpqc::KeyPair::from_pem(pem)
                    .map(Secret::Exp)
                    .map_err(|e| Fail::new(format!("{}: {e}", path.display())))
            }
            _ => {}
        }
    }
    if pem.contains("-----BEGIN XENSEAL EXPERIMENTAL KPQC") {
        return Err(not_this_build(path));
    }
    if xenseal::encrypted::is_encrypted_pem(pem) {
        return with_passphrase(path, |pw| KeyPair::from_encrypted_pkcs8_pem(pem, pw))
            .map(Secret::Std);
    }
    KeyPair::from_pkcs8_pem(pem)
        .map(Secret::Std)
        .map_err(|_| Fail::new(format!("{} is not a xenseal secret key", path.display())))
}

fn not_this_build(path: &Path) -> Fail {
    Fail::new(format!(
        "{} is an EXPERIMENTAL HAETAE key, which this build cannot read",
        path.display()
    ))
    .hint("build xenseal-cli with --features kpqc-experimental")
}

/// Asks for the passphrase (or reads XENSEAL_PASSPHRASE) and retries a
/// wrong one up to twice when typed at a terminal.
fn with_passphrase<T>(
    path: &Path,
    open: impl Fn(&[u8]) -> Result<T, xenseal::KeyFileError>,
) -> Res<T> {
    let from_env = std::env::var("XENSEAL_PASSPHRASE").ok();
    let mut tries = 0;
    loop {
        let pw = match &from_env {
            Some(p) => p.clone(),
            None => prompt_password("Passphrase: ")?,
        };
        match open(pw.as_bytes()) {
            Ok(k) => return Ok(k),
            Err(xenseal::KeyFileError::WrongPassphrase) if from_env.is_none() && tries < 2 => {
                tries += 1;
                eprintln!("{WARN}  Wrong passphrase. Try again.{WARN:#}");
            }
            Err(e) => return Err(Fail::new(format!("{}: {e}", path.display()))),
        }
    }
}

// ---------------------------------------------------------------- verify

fn verify(file: &Path, public: Option<PathBuf>, seal: Option<PathBuf>, quiet: bool) -> Res {
    let seal_path = seal.unwrap_or_else(|| seal_path_for(file));
    let seal = read_seal(&seal_path)?;
    let (pk, pk_label) = load_public_key(public, seal_suite(&seal))?;
    let reader = fs::File::open(file).map_err(|e| io_fail(file, e))?;
    let result = pk.verify(&seal, io::BufReader::new(reader));
    let name = file.display().to_string();
    match result {
        Ok(()) => {
            if !quiet {
                println!();
                println!("  {OK}✓ VALID{OK:#}  {BOLD}{name}{BOLD:#}");
                println!("  {DIM}──────────────────────────────────────────────{DIM:#}");
                row(
                    "Signer",
                    &format!("{}  {}", group_hex(seal.signer()), pk_label),
                );
                seal_rows(&seal);
                println!();
            }
            Ok(())
        }
        Err(e) => {
            let (why, hint) = match &e {
                SealError::ContentMismatch => {
                    ("the file has changed since it was signed".to_string(), None)
                }
                SealError::WrongKey if suite_name(pk.suite()) != suite_name(seal_suite(&seal)) => (
                    "the seal and the key use different algorithms".to_string(),
                    Some(format!(
                        "seal {} · key {}",
                        exp::algorithm(seal_suite(&seal)),
                        exp::algorithm(pk.suite())
                    )),
                ),
                SealError::WrongKey => (
                    "the seal was made with a different key".to_string(),
                    Some(format!(
                        "seal signer {} · given key {}",
                        group_hex(seal.signer()),
                        group_hex(&pk.fingerprint())
                    )),
                ),
                SealError::InvalidSignature => (
                    "the seal's signature is not valid (forged or damaged)".to_string(),
                    None,
                ),
                SealError::Io(err) => {
                    return Err(io_fail(file, io::Error::new(err.kind(), err.to_string())))
                }
                other => (other.to_string(), None),
            };
            println!();
            println!("  {BAD}✗ INVALID{BAD:#}  {BOLD}{name}{BOLD:#}");
            println!("  {DIM}──────────────────────────────────────────────{DIM:#}");
            row("Reason", &why);
            if let Some(h) = hint {
                row("", &h);
            }
            println!();
            Err(Fail {
                msg: format!("{name}: verification failed"),
                hint: None,
                code: 1,
            })
        }
    }
}

fn load_public_key(public: Option<PathBuf>, suite: Option<exp::Suite>) -> Res<(Public, String)> {
    let (path, own) = match public {
        Some(p) => (p, false),
        None => (home_dir()?.join(pub_file(suite)), true),
    };
    let text = fs::read_to_string(&path).map_err(|e| {
        let f = io_fail(&path, e);
        if own {
            f.hint("pass the signer's public key with -p SIGNER.pub")
        } else {
            f
        }
    })?;
    let pk = parse_public_key(&path, &text)?;
    let label = if own {
        "(your key)".to_string()
    } else {
        format!(
            "({})",
            path.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        )
    };
    let dim_label = format!("{DIM}{label}{DIM:#}");
    Ok((pk, dim_label))
}

fn parse_public_key(path: &Path, text: &str) -> Res<Public> {
    #[cfg(feature = "kpqc-experimental")]
    {
        use xenseal::kpqc::keyfile;
        if keyfile::pem_label(text).as_deref() == Some(keyfile::PUBLIC_KEY_LABEL) {
            return xenseal::kpqc::PublicKey::from_pem(text)
                .map(Public::Exp)
                .map_err(|e| Fail::new(format!("{}: {e}", path.display())));
        }
    }
    if text.contains("-----BEGIN XENSEAL EXPERIMENTAL KPQC") {
        return Err(not_this_build(path));
    }
    if let Ok(pk) = PublicKey::from_pem(text).or_else(|_| PublicKey::from_base64(text.trim())) {
        return Ok(Public::Std(pk));
    }
    #[cfg(feature = "kpqc-experimental")]
    if let Ok(pk) = xenseal::kpqc::PublicKey::from_base64(text.trim()) {
        return Ok(Public::Exp(pk));
    }
    Err(Fail::new(format!(
        "{} is not a xenseal public key",
        path.display()
    )))
}

// ---------------------------------------------------------------- inspect / pubkey

fn inspect(path: &Path) -> Res {
    let seal_path = resolve_seal(path);
    let seal = read_seal(&seal_path)?;
    println!();
    println!(
        "  {BOLD}Seal{BOLD:#}  {}  {DIM}(not verified — use xenseal verify){DIM:#}",
        seal_path.display()
    );
    println!("  {DIM}──────────────────────────────────────────────{DIM:#}");
    row("Signer", &group_hex(seal.signer()));
    seal_rows(&seal);
    println!();
    Ok(())
}

fn pubkey(key: Option<PathBuf>, exp: &ExpArgs) -> Res {
    let path = match key {
        Some(k) => k,
        None => home_dir()?.join(pub_file(exp.suite())),
    };
    let text = fs::read_to_string(&path).map_err(|e| io_fail(&path, e))?;
    let pk = match parse_public_key(&path, &text) {
        Ok(pk) => pk,
        Err(_) => load_secret_key(Some(path.clone()), exp)?.public_key(),
    };
    print!("{}", pk.to_pem());
    eprintln!("{DIM}Fingerprint {}{DIM:#}", group_hex(&pk.fingerprint()));
    Ok(())
}

// ---------------------------------------------------------------- timestamp

fn timestamp(
    path: &Path,
    tsa: Option<String>,
    request: Option<PathBuf>,
    response: Option<PathBuf>,
) -> Res {
    let seal_path = resolve_seal(path);
    let seal = read_seal(&seal_path)?;
    if let Some(req) = request {
        let der = seal
            .timestamp_request()
            .map_err(|e| Fail::new(e.to_string()))?;
        fs::write(&req, der).map_err(|e| io_fail(&req, e))?;
        println!("  {OK}✓ Request written{OK:#}  {}", req.display());
        println!(
            "  {DIM}Send it with: curl -H 'Content-Type: application/timestamp-query' --data-binary @{} <TSA-URL> -o resp.tsr{DIM:#}",
            req.display()
        );
        return Ok(());
    }
    let resp = if let Some(r) = response {
        fs::read(&r).map_err(|e| io_fail(&r, e))?
    } else if let Some(url) = tsa {
        fetch_timestamp(
            &url,
            &seal
                .timestamp_request()
                .map_err(|e| Fail::new(e.to_string()))?,
        )?
    } else {
        return Err(Fail::new("say where the timestamp comes from")
            .hint("--tsa https://freetsa.org/tsr  (or --request / --response for offline use)"));
    };
    let seal = seal
        .with_timestamp_response(&resp)
        .map_err(|e| Fail::new(e.to_string()))?;
    fs::write(&seal_path, seal.to_json() + "\n").map_err(|e| io_fail(&seal_path, e))?;
    println!("  {OK}✓ Timestamp attached{OK:#}  {}", seal_path.display());
    if let Some(t) = seal.timestamp_gen_time_unverified() {
        row(
            "TSA time",
            &format!("{}  {DIM}(claimed by the TSA){DIM:#}", gen_time(t)),
        );
    }
    println!(
        "  {DIM}xenseal checked that the token is for this seal; check the TSA's own signature with openssl ts -verify.{DIM:#}"
    );
    Ok(())
}

#[cfg(feature = "tsa")]
fn fetch_timestamp(url: &str, request: &[u8]) -> Res<Vec<u8>> {
    eprint_status(&format!("Asking {url} …"));
    let mut resp = ureq::post(url)
        .header("Content-Type", "application/timestamp-query")
        .send(request)
        .map_err(|e| Fail::new(format!("timestamp request failed: {e}")))?;
    resp.body_mut()
        .with_config()
        .limit(1 << 20)
        .read_to_vec()
        .map_err(|e| Fail::new(format!("reading the TSA reply failed: {e}")))
}

#[cfg(not(feature = "tsa"))]
fn fetch_timestamp(_url: &str, _request: &[u8]) -> Res<Vec<u8>> {
    Err(Fail::new("this build has no HTTP client").hint("use --request and --response with curl"))
}

// ---------------------------------------------------------------- helpers

fn seal_rows(seal: &Seal) {
    row(
        "Signed at",
        &format!(
            "{}  {DIM}(signer's clock){DIM:#}",
            unix_to_utc(seal.signed_at())
        ),
    );
    if let Some(n) = seal.name() {
        row("Name", n);
    }
    if let Some(m) = seal.media_type() {
        row("Type", m);
    }
    let sha: String = seal.content_sha512()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    row(
        "Content",
        &format!("{} · SHA-512 {sha}…", human_size(seal.content_length())),
    );
    row("Algorithm", &exp::algorithm(seal_suite(seal)));
    match seal.timestamp_status() {
        TimestampStatus::Absent => row("Timestamp", &format!("{DIM}none{DIM:#}")),
        TimestampStatus::Attached => row(
            "Timestamp",
            &format!(
                "{}  {DIM}(RFC 3161 · TSA signature not checked){DIM:#}",
                seal.timestamp_gen_time_unverified()
                    .map(gen_time)
                    .unwrap_or_default()
            ),
        ),
        TimestampStatus::Invalid(why) => row("Timestamp", &format!("{WARN}ignored: {why}{WARN:#}")),
    }
}

fn row(label: &str, value: &str) {
    println!("  {DIM}{label:<12}{DIM:#}{value}");
}

fn eprint_status(msg: &str) {
    eprintln!("{DIM}  {msg}{DIM:#}");
}

fn read_seal(path: &Path) -> Res<Seal> {
    let json = fs::read_to_string(path).map_err(|e| {
        let f = io_fail(path, e);
        if path.to_string_lossy().ends_with(SEAL_SUFFIX) {
            f.hint("sign the file first, or pass the seal with -s")
        } else {
            f
        }
    })?;
    Seal::from_json(&json).map_err(|e| {
        let f = Fail::new(format!("{}: {e}", path.display()));
        if !cfg!(feature = "kpqc-experimental") && json.contains("\"XENSEAL-EXP-") {
            f.hint("this seal uses an EXPERIMENTAL HAETAE algorithm; build xenseal-cli with --features kpqc-experimental")
        } else {
            f
        }
    })
}

fn seal_path_for(file: &Path) -> PathBuf {
    let mut s = file.as_os_str().to_owned();
    s.push(SEAL_SUFFIX);
    PathBuf::from(s)
}

fn resolve_seal(path: &Path) -> PathBuf {
    if path.to_string_lossy().ends_with(SEAL_SUFFIX) {
        path.to_path_buf()
    } else {
        seal_path_for(path)
    }
}

fn home_dir() -> Res<PathBuf> {
    if let Some(d) = std::env::var_os("XENSEAL_HOME").filter(|d| !d.is_empty()) {
        return Ok(PathBuf::from(d));
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|d| !d.is_empty())
        .ok_or_else(|| Fail::new("cannot find your home directory").hint("set XENSEAL_HOME"))?;
    Ok(PathBuf::from(home).join(".xenseal"))
}

fn io_fail(path: &Path, e: io::Error) -> Fail {
    let what = match e.kind() {
        io::ErrorKind::NotFound => "not found".to_string(),
        io::ErrorKind::PermissionDenied => "permission denied".to_string(),
        _ => e.to_string(),
    };
    Fail::new(format!("{}: {what}", path.display()))
}

/// `3f9a1c…` → `3f9a 1c0b 77e2 …` for reading aloud and comparing by eye.
fn group_hex(hex: &str) -> String {
    hex.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(" ")
}

fn human_size(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    if n < 1024 {
        return format!("{n} bytes");
    }
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    format!("{v:.1} {}", UNITS[u])
}

/// `20261215093000Z` → `2026-12-15 09:30:00 UTC`.
fn gen_time(t: &str) -> String {
    let b = t.as_bytes();
    if b.len() < 15 {
        return t.to_string();
    }
    format!(
        "{}-{}-{} {}:{}:{} UTC",
        &t[0..4],
        &t[4..6],
        &t[6..8],
        &t[8..10],
        &t[10..12],
        &t[12..14]
    )
}

/// Seconds since 1970 → `YYYY-MM-DD HH:MM:SS UTC` (proleptic Gregorian).
fn unix_to_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        rem / 3600,
        rem / 60 % 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(unix_to_utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(unix_to_utc(951_782_400), "2000-02-29 00:00:00 UTC");
        assert_eq!(unix_to_utc(1_797_327_000), "2026-12-15 09:30:00 UTC");
        assert_eq!(gen_time("20261215093000Z"), "2026-12-15 09:30:00 UTC");
    }

    #[test]
    fn helpers() {
        assert_eq!(group_hex("3f9a1c0b77"), "3f9a 1c0b 77");
        assert_eq!(human_size(10), "10 bytes");
        assert_eq!(human_size(1536), "1.5 KB");
        assert_eq!(
            seal_path_for(Path::new("a/b.pdf")),
            PathBuf::from("a/b.pdf.xenseal.json")
        );
    }
}
