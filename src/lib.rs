use aes::cipher::InvalidLength;
use cfb_mode::cipher::KeyIvInit;

use thiserror::Error;
use url::Url;

type Aes128CfbEnc = cfb_mode::Encryptor<aes::Aes128>;
type Aes128CfbDec = cfb_mode::Decryptor<aes::Aes128>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("Hex error: {0}")]
    Hex(#[from] hex::FromHexError),
    #[error("AES key/IV error: {0}")]
    AesKeyIv(#[from] InvalidLength),
    #[error("URL parse error: {0}")]
    UrlParse(#[from] url::ParseError),
    #[error("UTF-8 error: {0}")]
    FromUtf8(#[from] std::string::FromUtf8Error),
}

pub fn encrypt_host(host: &str, key: &str, iv: &str) -> Result<String, Error> {
    let enc = Aes128CfbEnc::new_from_slices(key.as_bytes(), iv.as_bytes())?;
    let mut buffer = host.as_bytes().to_vec();
    enc.encrypt(&mut buffer);
    Ok(format!(
        "{}{}",
        hex::encode(iv.as_bytes()),
        hex::encode(buffer)
    ))
}

pub fn decrypt_host(host: &str, key: &str, iv: &str) -> Result<String, Error> {
    let dec = Aes128CfbDec::new_from_slices(key.as_bytes(), iv.as_bytes())?;
    let mut buffer = hex::decode(&host[iv.len() * 2..])?;
    dec.decrypt(&mut buffer);
    Ok(String::from_utf8(buffer)?)
}

pub struct Config {
    pub key: String,
    pub iv: String,
    pub host: String,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            key: String::from("wrdvpnisthebest!"),
            iv: String::from("wrdvpnisthebest!"),
            host: String::from("https://csvpn.lingnan.edu.cn"),
        }
    }
}

impl Config {
    pub fn encrypt_url(&self, url: &Url) -> Result<Url, Error> {
        let host = url.host_str().ok_or(url::ParseError::EmptyHost)?;

        let scheme_port = match url.port() {
            Some(p) => format!("{}-{}", url.scheme(), p),
            None => url.scheme().into(),
        };

        let enc_host = encrypt_host(host, &self.key, &self.iv)?;

        let mut result = Url::parse(&self.host)?;
        {
            let mut segs = result
                .path_segments_mut()
                .map_err(|_| url::ParseError::RelativeUrlWithoutBase)?;
            segs.push(&scheme_port).push(&enc_host);
            if let Some(orig_segs) = url.path_segments() {
                segs.extend(orig_segs);
            }
        }
        result.set_query(url.query());
        Ok(result)
    }

    pub fn decrypt_url(&self, url: &Url) -> Result<Url, Error> {
        use url::ParseError::RelativeUrlWithoutBase as E;
        let mut segs = url.path_segments().ok_or(E)?;
        let scheme_port = segs.next().ok_or(E)?;
        let enc_host = segs.next().ok_or(E)?;

        let (scheme, port) = match scheme_port.split_once('-') {
            Some((s, p)) => (s, Some(p)),
            None => (scheme_port, None),
        };

        let host = decrypt_host(enc_host, &self.key, &self.iv)?;

        let mut result = Url::parse(&format!("{scheme}://{host}"))?;
        if let Some(p) = port {
            let port: u16 = p.parse().map_err(|_| E)?;
            result.set_port(Some(port)).map_err(|_| E)?;
        }
        result
            .path_segments_mut()
            .map_err(|_| E)?
            .clear()
            .extend(segs);
        result.set_query(url.query());
        Ok(result)
    }
}

#[cfg(test)]
#[test]
fn t() -> Result<(), Error> {
    let conf = Config::default();
    let i = Url::parse("https://baidu.com/")?;
    let o = Url::parse(
        "https://csvpn.lingnan.edu.cn/https/77726476706e69737468656265737421f2f64898327e6b5f73/",
    )?;
    assert_eq!(conf.encrypt_url(&i)?, o);
    assert_eq!(conf.decrypt_url(&o)?, i);
    Ok(())
}
