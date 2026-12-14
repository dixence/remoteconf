// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

use super::*;

// The keys and time of AWS's SigV4 test suite (aws-c-auth tests/aws-signing-test-suite/v4).
fn suite_keys(token: Option<&str>) -> Keys {
    Keys {
        access_key_id: "AKIDEXAMPLE".into(),
        secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(),
        session_token: token.map(String::from),
    }
}
const SUITE_DATE: &str = "20150830T123600Z";
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

// The keys and time of the S3 documentation's examples (Authenticating requests: Authorization header).
fn s3_doc_keys() -> Keys {
    Keys {
        access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
        secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
        session_token: None,
    }
}
const S3_DOC_MS: u64 = 1_369_353_600_000;

fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
    items.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> &'a str {
    &headers.iter().find(|(n, _)| n == name).unwrap().1
}

#[test]
fn get_vanilla() {
    let keys = suite_keys(None);
    let scope = Scope { keys: &keys, region: "us-east-1", service: "service", amz_date: SUITE_DATE };
    let headers = pairs(&[("Host", "example.amazonaws.com"), ("X-Amz-Date", SUITE_DATE)]);
    let signed = signature(&scope, "GET", "/", &[], &headers, EMPTY_SHA256);
    assert_eq!(
        signed.canonical_request,
        "GET\n/\n\nhost:example.amazonaws.com\nx-amz-date:20150830T123600Z\n\nhost;x-amz-date\n\
         e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        signed.string_to_sign,
        "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/service/aws4_request\n\
         bb579772317eb040ac9ed261061d46c1f17a8133879d6129b6e1c25292927e63"
    );
    assert_eq!(
        signed.authorization,
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
         SignedHeaders=host;x-amz-date, \
         Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
    );
}

#[test]
fn get_vanilla_query_order_key_case() {
    let keys = suite_keys(None);
    let scope = Scope { keys: &keys, region: "us-east-1", service: "service", amz_date: SUITE_DATE };
    let headers = pairs(&[("Host", "example.amazonaws.com"), ("X-Amz-Date", SUITE_DATE)]);
    let query = pairs(&[("Param2", "value2"), ("Param1", "value1")]);
    let signed = signature(&scope, "GET", "/", &query, &headers, EMPTY_SHA256);
    assert_eq!(
        signed.canonical_request,
        "GET\n/\nParam1=value1&Param2=value2\nhost:example.amazonaws.com\nx-amz-date:20150830T123600Z\n\n\
         host;x-amz-date\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        signed.string_to_sign,
        "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/service/aws4_request\n\
         816cd5b414d056048ba4f7c5386d6e0533120fb1fcfa93762cf0fc39e2cf19e0"
    );
    assert_eq!(signed.signature, "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500");
}

#[test]
fn post_sts_header_before() {
    let token = "AQoDYXdzEPT//////////wEXAMPLEtc764bNrC9SAPBSM22wDOk4x4HIZ8j4FZTwdQWLWsKWHGBuFqwAeMicRXmxfpSPfIeoIYRqTflfKD8YUuwthAx7mSEI/qkPpKPi/kMcGdQrmGdeehM4IC1NtBmUpp2wUE8phUZampKsburEDy0KPkyQDYwT7WZ0wq5VSXDvp75YU9HFvlRd8Tx6q6fE8YQcHNVXAkiY9q6d+xo0rKwT38xVqr7ZD0u0iPPkUL64lIZbqBAz+scqKmlzm8FDrypNC9Yjc8fPOLn9FX9KSYvKTr4rvx3iSIlTJabIQwj2ICCR/oLxBA==";
    let keys = suite_keys(Some(token));
    let scope = Scope { keys: &keys, region: "us-east-1", service: "service", amz_date: SUITE_DATE };
    let headers = pairs(&[("Host", "example.amazonaws.com"), ("X-Amz-Security-Token", token), ("X-Amz-Date", SUITE_DATE)]);
    let signed = signature(&scope, "POST", "/", &[], &headers, EMPTY_SHA256);
    assert_eq!(
        signed.string_to_sign,
        "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/service/aws4_request\n\
         c237e1b440d4c63c32ca95b5b99481081cb7b13c7e40434868e71567c1a882f6"
    );
    assert_eq!(signed.signature, "85d96828115b5dc0cfc3bd16ad9e210dd772bbebba041836c64533a82be05ead");
}

#[test]
fn post_x_www_form_urlencoded_through_sign() {
    let mut headers = pairs(&[("Content-Type", "application/x-www-form-urlencoded"), ("Content-Length", "13")]);
    sign(
        &suite_keys(None),
        "us-east-1",
        "service",
        1_440_938_160_000,
        "POST",
        "example.amazonaws.com",
        "/",
        &[],
        &mut headers,
        b"Param1=value1",
    );
    assert_eq!(header(&headers, "x-amz-content-sha256"), "9095672bbd1f56dfc5b65f3e153adc8731a4a654192329106275f4c7b24d0b6e");
    assert_eq!(
        header(&headers, "authorization"),
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
         SignedHeaders=content-length;content-type;host;x-amz-content-sha256;x-amz-date, \
         Signature=d3875051da38690788ef43de4db0d8f280229d82040bfac253562e56c3f20e0b"
    );
}

#[test]
fn s3_get_object() {
    let mut headers = pairs(&[("Range", "bytes=0-9")]);
    sign(&s3_doc_keys(), "us-east-1", "s3", S3_DOC_MS, "GET", "examplebucket.s3.amazonaws.com", "/test.txt", &[], &mut headers, b"");
    assert_eq!(
        header(&headers, "authorization"),
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, \
         SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, \
         Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
    );
}

#[test]
fn s3_put_object_encodes_the_key() {
    let mut headers = pairs(&[("Date", "Fri, 24 May 2013 00:00:00 GMT"), ("x-amz-storage-class", "REDUCED_REDUNDANCY")]);
    let path = encode_path("/test$file.text");
    assert_eq!(path, "/test%24file.text");
    sign(
        &s3_doc_keys(),
        "us-east-1",
        "s3",
        S3_DOC_MS,
        "PUT",
        "examplebucket.s3.amazonaws.com",
        &path,
        &[],
        &mut headers,
        b"Welcome to Amazon S3.",
    );
    assert!(header(&headers, "authorization").ends_with("Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"));
}

#[test]
fn s3_get_lifecycle_and_list() {
    let sign_get = |query: &[(String, String)]| {
        let mut headers = Vec::new();
        sign(&s3_doc_keys(), "us-east-1", "s3", S3_DOC_MS, "GET", "examplebucket.s3.amazonaws.com", "/", query, &mut headers, b"");
        header(&headers, "authorization").rsplit('=').next().unwrap().to_string()
    };
    assert_eq!(sign_get(&pairs(&[("lifecycle", "")])), "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543");
    assert_eq!(sign_get(&pairs(&[("prefix", "J"), ("max-keys", "2")])), "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7");
}

#[test]
fn session_token_is_signed() {
    let mut keys = s3_doc_keys();
    keys.session_token = Some("token".into());
    let mut headers = Vec::new();
    sign(&keys, "us-east-1", "s3", S3_DOC_MS, "GET", "h", "/", &[], &mut headers, b"");
    assert_eq!(header(&headers, "x-amz-security-token"), "token");
    assert!(header(&headers, "authorization").contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token,"));
}

#[test]
fn query_values_are_encoded() {
    let query = pairs(&[("prefix", "a b/c+d"), ("versions", "")]);
    assert_eq!(canonical_query(&query), "prefix=a%20b%2Fc%2Bd&versions=");
}

#[test]
fn dates() {
    assert_eq!(format_amz_date(1_440_938_160_000), "20150830T123600Z");
    assert_eq!(format_amz_date(S3_DOC_MS), "20130524T000000Z");
    assert_eq!(format_amz_date(951_782_400_000), "20000229T000000Z");
    for days in [-1, 0, 11_016, 16_677, 20_000, 60_000] {
        let (y, m, d) = civil_from_days(days);
        assert_eq!(days_from_civil(y, m, d), days);
    }
}
