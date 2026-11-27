// SPDX-License-Identifier: CC0-1.0

//! Launch templates and VPC endpoints are REGIONAL resources: each is created in the Region
//! its create was signed for (an endpoint in the Region of its VPC), and a request signed for
//! another Region neither reports it (unfiltered, by a filter naming it, or by id or name) nor
//! acts on it — an id or a name of another Region is refused with the not-found code of its
//! kind, exactly as one no resource ever carried is. A launch template name is unique only
//! within its Region, so one name may be held once in each.
//!
//! Driven over `ec2Query` through the crate's shared [`super::ec2_query`] harness, signed for
//! each Region in turn.

use smithy_server_runtime::MultiServiceRouter;

use super::ec2_query::{call, element, elements, emulator, error_code, filters, indexed};

/// The Region every resource here is created in.
const HOME: &str = "us-east-1";
/// The Region that must see none of them.
const AWAY: &str = "eu-north-1";

/// `InvalidLaunchTemplateId.NotFound`: a launch template id this Region holds no template for.
const TEMPLATE_ID_NOT_FOUND: &str = "InvalidLaunchTemplateId.NotFound";
/// `InvalidLaunchTemplateName.NotFoundException`: a name this Region holds no template under.
const TEMPLATE_NAME_NOT_FOUND: &str = "InvalidLaunchTemplateName.NotFoundException";
/// `InvalidVpcEndpointId.NotFound`: an endpoint id this Region holds no endpoint for.
const ENDPOINT_NOT_FOUND: &str = "InvalidVpcEndpointId.NotFound";

fn p(name: &str, value: &str) -> (String, String) {
    (name.to_string(), value.to_string())
}

/// One call that must be served, answering its body.
async fn ok(
    router: &MultiServiceRouter,
    region: &str,
    action: &str,
    params: &[(String, String)],
) -> String {
    let (status, body) = call(router, region, action, params).await;
    assert_eq!(status, 200, "{action} in {region}: {body}");
    body
}

/// One call that must be refused with `code`, answering the refusal's body.
async fn refused(
    router: &MultiServiceRouter,
    region: &str,
    action: &str,
    params: &[(String, String)],
    code: &str,
) -> String {
    let (status, body) = call(router, region, action, params).await;
    assert_eq!(status, 400, "{action} in {region} must be refused {code}: {body}");
    assert_eq!(error_code(&body), code, "{action} in {region}: {body}");
    body
}

/// An image a fresh account publishes, for a template a fleet can launch from.
fn image_id() -> String {
    service_com_amazonaws_ec2_amazonec2::state::ComAmazonawsEc2Amazonec2State::default()
        .images
        .keys()
        .next()
        .cloned()
        .expect("a fresh account must publish at least one image")
}

/// A launch template named `name` in `region`, answering its `LaunchTemplateId`.
async fn launch_template(router: &MultiServiceRouter, region: &str, name: &str) -> String {
    let body = ok(
        router,
        region,
        "CreateLaunchTemplate",
        &[
            p("LaunchTemplateName", name),
            p("LaunchTemplateData.InstanceType", "t3.micro"),
            p("LaunchTemplateData.ImageId", &image_id()),
        ],
    )
    .await;
    element(&body, "launchTemplateId").expect("CreateLaunchTemplate returns a launchTemplateId")
}

/// The ids `DescribeLaunchTemplates` in `region` reports for `params`.
async fn described_templates(
    router: &MultiServiceRouter,
    region: &str,
    params: &[(String, String)],
) -> Vec<String> {
    elements(&ok(router, region, "DescribeLaunchTemplates", params).await, "launchTemplateId")
}

#[tokio::test]
async fn launch_templates_are_scoped_to_the_region_they_were_created_in() {
    let (router, _engine) = emulator();
    let name = "region-scoped-template";
    let id = launch_template(&router, HOME, name).await;
    let by_id = indexed("LaunchTemplateId", &[id.as_str()]);
    let by_name = indexed("LaunchTemplateName", &[name]);
    let by_filter = filters(&[("launch-template-name", &[name])]);

    // Present in the Region it was created in, by every form.
    assert!(described_templates(&router, HOME, &[]).await.contains(&id));
    assert_eq!(described_templates(&router, HOME, &by_id).await, vec![id.clone()]);
    assert_eq!(described_templates(&router, HOME, &by_name).await, vec![id.clone()]);
    assert_eq!(described_templates(&router, HOME, &by_filter).await, vec![id.clone()]);

    // Absent from the other Region's account-wide report and from a filter naming it, and
    // refused there by id and by name.
    assert!(!described_templates(&router, AWAY, &[]).await.contains(&id), "{AWAY} leaks {id}");
    assert!(described_templates(&router, AWAY, &by_filter).await.is_empty());
    refused(&router, AWAY, "DescribeLaunchTemplates", &by_id, TEMPLATE_ID_NOT_FOUND).await;
    refused(&router, AWAY, "DescribeLaunchTemplates", &by_name, TEMPLATE_NAME_NOT_FOUND).await;

    // Its versions likewise: reported at home, not in the other Region's unselected report,
    // and refused there by id and by name.
    let versions = ok(&router, HOME, "DescribeLaunchTemplateVersions", &[p("LaunchTemplateId", &id)]).await;
    assert_eq!(elements(&versions, "launchTemplateId"), vec![id.clone()], "{versions}");
    // A request naming no template reads the `$Latest` version of every template the Region
    // holds (the operation requires that alias when no template is named).
    let every_latest = [p("LaunchTemplateVersion.1", "$Latest")];
    let home = ok(&router, HOME, "DescribeLaunchTemplateVersions", &every_latest).await;
    assert!(elements(&home, "launchTemplateId").contains(&id), "{HOME} omits {id}'s versions: {home}");
    let away = ok(&router, AWAY, "DescribeLaunchTemplateVersions", &every_latest).await;
    assert!(!elements(&away, "launchTemplateId").contains(&id), "{AWAY} leaks {id}'s versions: {away}");
    refused(&router, AWAY, "DescribeLaunchTemplateVersions", &[p("LaunchTemplateId", &id)], TEMPLATE_ID_NOT_FOUND).await;
    refused(&router, AWAY, "DescribeLaunchTemplateVersions", &[p("LaunchTemplateName", name)], TEMPLATE_NAME_NOT_FOUND).await;

    // Nothing in the other Region can change it, tag it, delete it or launch from it.
    refused(
        &router,
        AWAY,
        "CreateLaunchTemplateVersion",
        &[p("LaunchTemplateId", &id), p("LaunchTemplateData.InstanceType", "t3.small")],
        TEMPLATE_ID_NOT_FOUND,
    )
    .await;
    refused(
        &router,
        AWAY,
        "ModifyLaunchTemplate",
        &[p("LaunchTemplateId", &id), p("SetDefaultVersion", "1")],
        TEMPLATE_ID_NOT_FOUND,
    )
    .await;
    refused(
        &router,
        AWAY,
        "DeleteLaunchTemplateVersions",
        &[p("LaunchTemplateId", &id), p("LaunchTemplateVersion.1", "1")],
        TEMPLATE_ID_NOT_FOUND,
    )
    .await;
    refused(
        &router,
        AWAY,
        "CreateTags",
        &[p("ResourceId.1", &id), p("Tag.1.Key", "k"), p("Tag.1.Value", "v")],
        TEMPLATE_ID_NOT_FOUND,
    )
    .await;
    refused(&router, AWAY, "DeleteLaunchTemplate", &[p("LaunchTemplateId", &id)], TEMPLATE_ID_NOT_FOUND).await;
    refused(&router, AWAY, "DeleteLaunchTemplate", &[p("LaunchTemplateName", name)], TEMPLATE_NAME_NOT_FOUND).await;
    refused(
        &router,
        AWAY,
        "RunInstances",
        &[
            p("LaunchTemplate.LaunchTemplateId", &id),
            p("MinCount", "1"),
            p("MaxCount", "1"),
        ],
        TEMPLATE_ID_NOT_FOUND,
    )
    .await;
    refused(
        &router,
        AWAY,
        "RunInstances",
        &[
            p("LaunchTemplate.LaunchTemplateName", name),
            p("MinCount", "1"),
            p("MaxCount", "1"),
        ],
        TEMPLATE_NAME_NOT_FOUND,
    )
    .await;
    // `CreateFleet` answers an id it holds no template for as a malformed one (its recorded
    // contract); another Region's template is no template of the fleet's Region.
    let fleet = |template_id: &str| {
        vec![
            p("LaunchTemplateConfigs.1.LaunchTemplateSpecification.LaunchTemplateId", template_id),
            p("Type", "maintain"),
            p("TargetCapacitySpecification.TotalTargetCapacity", "0"),
        ]
    };
    refused(&router, AWAY, "CreateFleet", &fleet(&id), "InvalidLaunchTemplateId.Malformed").await;
    ok(&router, HOME, "CreateFleet", &fleet(&id)).await;

    // Still the home Region's, untouched by everything above: tagging and modifying it there
    // works.
    ok(
        &router,
        HOME,
        "CreateTags",
        &[p("ResourceId.1", &id), p("Tag.1.Key", "k"), p("Tag.1.Value", "v")],
    )
    .await;
    ok(&router, HOME, "ModifyLaunchTemplate", &[p("LaunchTemplateId", &id), p("SetDefaultVersion", "1")]).await;
    ok(&router, HOME, "DeleteLaunchTemplate", &[p("LaunchTemplateId", &id)]).await;
    assert!(!described_templates(&router, HOME, &[]).await.contains(&id));
}

#[tokio::test]
async fn a_launch_template_name_is_unique_only_within_its_region() {
    let (router, _engine) = emulator();
    let name = "one-name-two-regions";
    let home_id = launch_template(&router, HOME, name).await;

    // The same name is free in the other Region, and the two templates coexist.
    let away_id = launch_template(&router, AWAY, name).await;
    assert_ne!(home_id, away_id);
    for (region, own) in [(HOME, &home_id), (AWAY, &away_id)] {
        let named = described_templates(&router, region, &indexed("LaunchTemplateName", &[name])).await;
        assert_eq!(named, vec![own.clone()], "{region} by name");
        let all = described_templates(&router, region, &[]).await;
        assert_eq!(all, vec![own.clone()], "{region} unfiltered");
    }
    // A second create of the name in the SAME Region is still a duplicate.
    refused(
        &router,
        HOME,
        "CreateLaunchTemplate",
        &[p("LaunchTemplateName", name), p("LaunchTemplateData.InstanceType", "t3.micro")],
        "InvalidLaunchTemplateName.AlreadyExistsException",
    )
    .await;

    // A version added by name in one Region goes to that Region's template.
    ok(
        &router,
        AWAY,
        "CreateLaunchTemplateVersion",
        &[p("LaunchTemplateName", name), p("LaunchTemplateData.InstanceType", "t3.small")],
    )
    .await;
    let home = ok(&router, HOME, "DescribeLaunchTemplates", &indexed("LaunchTemplateId", &[home_id.as_str()])).await;
    assert_eq!(elements(&home, "latestVersionNumber"), vec!["1".to_string()], "{home}");
    let away = ok(&router, AWAY, "DescribeLaunchTemplates", &indexed("LaunchTemplateId", &[away_id.as_str()])).await;
    assert_eq!(elements(&away, "latestVersionNumber"), vec!["2".to_string()], "{away}");

    // Deleting the name in one Region leaves the other Region's template alone.
    ok(&router, AWAY, "DeleteLaunchTemplate", &[p("LaunchTemplateName", name)]).await;
    assert_eq!(
        described_templates(&router, HOME, &indexed("LaunchTemplateName", &[name])).await,
        vec![home_id.clone()]
    );
    refused(
        &router,
        AWAY,
        "DescribeLaunchTemplates",
        &indexed("LaunchTemplateName", &[name]),
        TEMPLATE_NAME_NOT_FOUND,
    )
    .await;
}

/// A VPC in `region` and a gateway endpoint to that Region's Amazon S3 in it, as
/// `(vpc_id, vpc_endpoint_id)`.
async fn gateway_endpoint(router: &MultiServiceRouter, region: &str) -> (String, String) {
    let body = ok(router, region, "CreateVpc", &[p("CidrBlock", "10.30.0.0/16")]).await;
    let vpc_id = element(&body, "vpcId").expect("CreateVpc returns a vpcId");
    let body = ok(
        router,
        region,
        "CreateVpcEndpoint",
        &[
            p("VpcId", &vpc_id),
            p("ServiceName", &format!("com.amazonaws.{region}.s3")),
            p("VpcEndpointType", "Gateway"),
        ],
    )
    .await;
    let endpoint_id = element(&body, "vpcEndpointId").expect("CreateVpcEndpoint returns an id");
    (vpc_id, endpoint_id)
}

#[tokio::test]
async fn vpc_endpoints_are_scoped_to_the_region_of_their_vpc() {
    let (router, _engine) = emulator();
    let (_, id) = gateway_endpoint(&router, HOME).await;
    let (_, away_own) = gateway_endpoint(&router, AWAY).await;
    let by_id = indexed("VpcEndpointId", &[id.as_str()]);

    // Present in the Region of its VPC, by every form.
    let home = ok(&router, HOME, "DescribeVpcEndpoints", &[]).await;
    assert_eq!(elements(&home, "vpcEndpointId"), vec![id.clone()], "{home}");
    let home = ok(&router, HOME, "DescribeVpcEndpoints", &by_id).await;
    assert_eq!(elements(&home, "vpcEndpointId"), vec![id.clone()], "{home}");

    // The other Region reports only its own endpoint, matches nothing on a filter naming this
    // one, and refuses it by id.
    let away = ok(&router, AWAY, "DescribeVpcEndpoints", &[]).await;
    assert_eq!(elements(&away, "vpcEndpointId"), vec![away_own.clone()], "{AWAY} leaks {id}: {away}");
    let away = ok(&router, AWAY, "DescribeVpcEndpoints", &filters(&[("vpc-endpoint-id", &[id.as_str()])])).await;
    assert!(elements(&away, "vpcEndpointId").is_empty(), "{away}");
    refused(&router, AWAY, "DescribeVpcEndpoints", &by_id, ENDPOINT_NOT_FOUND).await;
    refused(&router, AWAY, "DescribeVpcEndpointAssociations", &by_id, ENDPOINT_NOT_FOUND).await;

    // Nothing in the other Region can modify it, tag it or delete it.
    refused(
        &router,
        AWAY,
        "ModifyVpcEndpoint",
        &[p("VpcEndpointId", &id), p("ResetPolicy", "true")],
        ENDPOINT_NOT_FOUND,
    )
    .await;
    refused(
        &router,
        AWAY,
        "CreateTags",
        &[p("ResourceId.1", &id), p("Tag.1.Key", "k"), p("Tag.1.Value", "v")],
        ENDPOINT_NOT_FOUND,
    )
    .await;
    let body = ok(&router, AWAY, "DeleteVpcEndpoints", &by_id).await;
    assert_eq!(elements(&body, "resourceId"), vec![id.clone()], "{body}");
    assert_eq!(elements(&body, "code"), vec!["InvalidVpcEndpoint.NotFound".to_string()], "{body}");

    // Still the home Region's, untouched by everything above.
    let home = ok(&router, HOME, "DescribeVpcEndpoints", &by_id).await;
    assert_eq!(elements(&home, "vpcEndpointId"), vec![id.clone()], "{home}");
    ok(&router, HOME, "ModifyVpcEndpoint", &[p("VpcEndpointId", &id), p("ResetPolicy", "true")]).await;
    ok(
        &router,
        HOME,
        "CreateTags",
        &[p("ResourceId.1", &id), p("Tag.1.Key", "k"), p("Tag.1.Value", "v")],
    )
    .await;
    let body = ok(&router, HOME, "DeleteVpcEndpoints", &by_id).await;
    assert!(elements(&body, "resourceId").is_empty(), "{body}");
}
