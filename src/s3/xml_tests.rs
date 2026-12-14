// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

use super::*;

// Shaped after the examples of the S3 API reference, with an entity in a key as S3 escapes it.
const LIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>bucket</Name>
  <Prefix>app/conf/</Prefix>
  <KeyCount>2</KeyCount>
  <MaxKeys>1000</MaxKeys>
  <IsTruncated>false</IsTruncated>
  <Contents>
    <Key>app/conf/_schema.json</Key>
    <LastModified>2026-11-29T01:02:03.000Z</LastModified>
    <ETag>&quot;599bab3ed2c697f1d26842727561fd94&quot;</ETag>
    <Size>857</Size>
    <StorageClass>STANDARD</StorageClass>
  </Contents>
  <Contents>
    <Key>app/conf/a&amp;b &lt;c&gt;.json</Key>
    <LastModified>2026-11-29T01:02:04.000Z</LastModified>
    <ETag>"9b2cf535f27731c974343645a3985328"</ETag>
    <Size>0</Size>
    <StorageClass>STANDARD</StorageClass>
  </Contents>
</ListBucketResult>"#;

#[test]
fn parses_a_listing() {
    let (entries, truncated) = list_objects(LIST.as_bytes()).unwrap();
    assert!(!truncated);
    assert_eq!(
        entries,
        vec![
            Entry { key: "app/conf/_schema.json".into(), etag: "\"599bab3ed2c697f1d26842727561fd94\"".into(), size: 857 },
            Entry { key: "app/conf/a&b <c>.json".into(), etag: "\"9b2cf535f27731c974343645a3985328\"".into(), size: 0 },
        ]
    );
}

#[test]
fn parses_an_empty_truncated_listing() {
    let xml = r#"<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>b</Name><Prefix>x/</Prefix><KeyCount>0</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>true</IsTruncated><NextContinuationToken>t</NextContinuationToken></ListBucketResult>"#;
    assert_eq!(list_objects(xml.as_bytes()).unwrap(), (vec![], true));
}

#[test]
fn a_listing_without_a_key_is_refused() {
    let xml = "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><ETag>\"e\"</ETag><Size>1</Size></Contents></ListBucketResult>";
    assert!(matches!(list_objects(xml.as_bytes()), Err(StoreError::Transport(_))));
    assert!(matches!(list_objects(b"<Error><Code>x</Code></Error>"), Err(StoreError::Transport(_))));
}

const VERSIONS: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01">
  <Name>bucket</Name>
  <Prefix>my-image.jpg</Prefix>
  <KeyMarker/>
  <VersionIdMarker/>
  <MaxKeys>5</MaxKeys>
  <IsTruncated>true</IsTruncated>
  <NextKeyMarker>my-image.jpg</NextKeyMarker>
  <NextVersionIdMarker>3/L4kqtJlcpXroDVBH40Nr8X8gdRQBpUMLUo</NextVersionIdMarker>
  <DeleteMarker>
    <Key>my-image.jpg</Key>
    <VersionId>03jpff543dhffds434rfdsFDN943fdsFkdmqnh892</VersionId>
    <IsLatest>true</IsLatest>
    <LastModified>2009-11-12T17:50:30.000Z</LastModified>
    <Owner><ID>75aa57f09aa0c8caeab4f8c24e99d10f8e7faeebf76c078efc7c6caea54ba06a</ID></Owner>
  </DeleteMarker>
  <Version>
    <Key>my-image.jpg</Key>
    <VersionId>3/L4kqtJl40Nr8X8gdRQBpUMLUo</VersionId>
    <IsLatest>false</IsLatest>
    <LastModified>2009-10-12T17:50:30.000Z</LastModified>
    <ETag>&quot;fba9dede5f27731c9771645a39863328&quot;</ETag>
    <Size>434234</Size>
    <StorageClass>STANDARD</StorageClass>
  </Version>
  <Version>
    <Key>my-image.jpg-other</Key>
    <VersionId>null</VersionId>
    <IsLatest>true</IsLatest>
    <LastModified>2009-10-10T17:50:30Z</LastModified>
    <ETag>"9b2cf535f27731c974343645a3985328"</ETag>
    <Size>166434</Size>
    <StorageClass>STANDARD</StorageClass>
  </Version>
</ListVersionsResult>"#;

#[test]
fn parses_versions_and_delete_markers() {
    let page = list_versions(VERSIONS.as_bytes()).unwrap();
    assert!(page.truncated);
    assert_eq!(page.next_key_marker.as_deref(), Some("my-image.jpg"));
    assert_eq!(page.next_version_id_marker.as_deref(), Some("3/L4kqtJlcpXroDVBH40Nr8X8gdRQBpUMLUo"));
    assert_eq!(
        page.versions,
        vec![
            ListedVersion {
                key: "my-image.jpg".into(),
                is_latest: true,
                version: Version {
                    version_id: "03jpff543dhffds434rfdsFDN943fdsFkdmqnh892".into(),
                    etag: String::new(),
                    delete_marker: true,
                    last_modified_ms: 1_258_048_230_000,
                },
            },
            ListedVersion {
                key: "my-image.jpg".into(),
                is_latest: false,
                version: Version {
                    version_id: "3/L4kqtJl40Nr8X8gdRQBpUMLUo".into(),
                    etag: "\"fba9dede5f27731c9771645a39863328\"".into(),
                    delete_marker: false,
                    last_modified_ms: 1_255_369_830_000,
                },
            },
            ListedVersion {
                key: "my-image.jpg-other".into(),
                is_latest: true,
                version: Version {
                    version_id: "null".into(),
                    etag: "\"9b2cf535f27731c974343645a3985328\"".into(),
                    delete_marker: false,
                    last_modified_ms: 1_255_197_030_000,
                },
            },
        ]
    );
}

#[test]
fn parses_versioning() {
    let enabled =
        r#"<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>"#;
    assert_eq!(versioning_status(enabled.as_bytes()).unwrap().as_deref(), Some("Enabled"));
    let never = r#"<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"/>"#;
    assert_eq!(versioning_status(never.as_bytes()).unwrap(), None);
}

#[test]
fn parses_lifecycle_rules() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<LifecycleConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Rule>
    <ID>conf</ID>
    <Filter><Prefix>app/conf/</Prefix></Filter>
    <Status>Enabled</Status>
    <NoncurrentVersionExpiration>
      <NoncurrentDays>30</NoncurrentDays>
      <NewerNoncurrentVersions>5</NewerNoncurrentVersions>
    </NoncurrentVersionExpiration>
  </Rule>
  <Rule>
    <ID>markers</ID>
    <Filter/>
    <Status>Disabled</Status>
    <Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration>
  </Rule>
  <Rule>
    <ID>legacy</ID>
    <Prefix>logs/</Prefix>
    <Status>Enabled</Status>
    <Expiration><Days>7</Days></Expiration>
  </Rule>
  <Rule>
    <ID>tagged</ID>
    <Filter><And><Prefix>app/</Prefix><Tag><Key>k</Key><Value>v</Value></Tag></And></Filter>
    <Status>Enabled</Status>
    <Expiration><Days>1</Days></Expiration>
  </Rule>
</LifecycleConfiguration>"#;
    let rules = lifecycle_rules(xml.as_bytes()).unwrap();
    assert_eq!(
        rules,
        vec![
            LifecycleRule {
                prefix: Some("app/conf/".into()),
                enabled: true,
                lifecycle: Lifecycle { newer_noncurrent_versions: Some(5), noncurrent_days: Some(30), ..Lifecycle::default() },
            },
            LifecycleRule {
                prefix: Some(String::new()),
                enabled: false,
                lifecycle: Lifecycle { expired_delete_markers: true, ..Lifecycle::default() },
            },
            LifecycleRule {
                prefix: Some("logs/".into()),
                enabled: true,
                lifecycle: Lifecycle { expiration_days: Some(7), ..Lifecycle::default() },
            },
            LifecycleRule { prefix: None, enabled: true, lifecycle: Lifecycle { expiration_days: Some(1), ..Lifecycle::default() } },
        ]
    );
}

#[test]
fn parses_errors() {
    let s3 = r#"<?xml version="1.0" encoding="UTF-8"?>
<Error><Code>PreconditionFailed</Code><Message>At least one of the pre-conditions you specified did not hold</Message><Condition>If-Match</Condition><RequestId>1</RequestId></Error>"#;
    assert_eq!(
        error(s3.as_bytes()),
        Some(("PreconditionFailed".into(), "At least one of the pre-conditions you specified did not hold".into()))
    );
    let sts = r#"<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>InvalidIdentityToken</Code><Message>No OpenIDConnect provider found</Message></Error><RequestId>r</RequestId></ErrorResponse>"#;
    assert_eq!(error(sts.as_bytes()), Some(("InvalidIdentityToken".into(), "No OpenIDConnect provider found".into())));
    assert_eq!(error(b""), None);
    assert_eq!(error(b"not xml <"), None);
}

#[test]
fn parses_an_assumed_role() {
    let xml = r#"<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleWithWebIdentityResult>
    <SubjectFromWebIdentityToken>amzn1.account.AF6RHO7KZU5XRVQJGXK6HB56KR2A</SubjectFromWebIdentityToken>
    <Audience>client.5498841531868486423.1548@apps.example.com</Audience>
    <AssumedRoleUser>
      <Arn>arn:aws:sts::123456789012:assumed-role/FederatedWebIdentityRole/app1</Arn>
      <AssumedRoleId>AROACLKWSDQRAOEXAMPLE:app1</AssumedRoleId>
    </AssumedRoleUser>
    <Credentials>
      <SessionToken>AQoDYXdzEE0a8ANXXXXXXXXNO1ewxE5TijQyp+IEXAMPLE</SessionToken>
      <SecretAccessKey>wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY</SecretAccessKey>
      <Expiration>2014-10-24T23:00:23Z</Expiration>
      <AccessKeyId>ASgeIAIOSFODNN7EXAMPLE</AccessKeyId>
    </Credentials>
    <SourceIdentity>SourceIdentityValue</SourceIdentity>
    <Provider>www.amazon.com</Provider>
  </AssumeRoleWithWebIdentityResult>
  <ResponseMetadata><RequestId>ad4156e9-bce1-11e2-82e6-6b6efEXAMPLE</RequestId></ResponseMetadata>
</AssumeRoleWithWebIdentityResponse>"#;
    let (keys, expiration) = assumed_role(xml.as_bytes()).unwrap();
    assert_eq!(keys.access_key_id, "ASgeIAIOSFODNN7EXAMPLE");
    assert_eq!(keys.secret_access_key, "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY");
    assert_eq!(keys.session_token.as_deref(), Some("AQoDYXdzEE0a8ANXXXXXXXXNO1ewxE5TijQyp+IEXAMPLE"));
    assert_eq!(expiration, 1_414_191_623_000);
}

#[test]
fn parses_times() {
    assert_eq!(timestamp_ms("1970-01-01T00:00:00Z").unwrap(), 0);
    assert_eq!(timestamp_ms("2009-10-12T17:50:30.5Z").unwrap(), 1_255_369_830_500);
    assert_eq!(timestamp_ms("2009-10-12T17:50:30.123456Z").unwrap(), 1_255_369_830_123);
    assert_eq!(timestamp_ms("2009-10-12T17:50:30+00:00").unwrap(), 1_255_369_830_000);
    for bad in ["2009-10-12 17:50:30Z", "2009-13-12T17:50:30Z", "2009-10-12T17:50:30", "x"] {
        assert!(timestamp_ms(bad).is_err(), "{bad}");
    }
}
