// SPDX-License-Identifier: CC0-1.0

//! EBS volumes are scoped to the Region the request is signed for: `DescribeVolumes` and
//! `DescribeVolumeStatus` on one regional endpoint report only that Region's volumes, and
//! an id minted in another Region is refused `InvalidVolume.NotFound` rather than described.

use super::ec2_query::{call, element, elements, emulator, error_code, indexed};

async fn create_volume(
    router: &smithy_server_runtime::MultiServiceRouter,
    region: &str,
    zone: &str,
) -> String {
    let params = vec![
        ("AvailabilityZone".to_string(), zone.to_string()),
        ("Size".to_string(), "1".to_string()),
    ];
    let (status, body) = call(router, region, "CreateVolume", &params).await;
    assert_eq!(status, 200, "CreateVolume in {region}: {body}");
    element(&body, "volumeId").expect("CreateVolume returns a volumeId")
}

#[tokio::test]
async fn describe_volumes_reports_only_the_callers_region() {
    let (router, _engine) = emulator();
    let east = create_volume(&router, "us-east-1", "us-east-1a").await;
    let north = create_volume(&router, "eu-north-1", "eu-north-1a").await;

    for (region, own, foreign) in [
        ("us-east-1", &east, &north),
        ("eu-north-1", &north, &east),
    ] {
        for action in ["DescribeVolumes", "DescribeVolumeStatus"] {
            let (status, body) = call(&router, region, action, &[]).await;
            assert_eq!(status, 200, "{action} in {region}: {body}");
            let ids = elements(&body, "volumeId");
            assert!(ids.contains(own), "{action} in {region} omits its own {own}: {ids:?}");
            assert!(
                !ids.contains(foreign),
                "{action} in {region} leaks {foreign} of another Region: {ids:?}"
            );

            let (status, body) =
                call(&router, region, action, &indexed("VolumeId", &[foreign.as_str()])).await;
            assert_eq!(status, 400, "{action} in {region} by foreign id: {body}");
            assert_eq!(error_code(&body), "InvalidVolume.NotFound", "{body}");
        }
    }
}
