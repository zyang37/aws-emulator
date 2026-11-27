Issue-Severity: HIGH
Issue-Shape-Id: com.amazonaws.ec2#AmazonEC2
Issue-Related: 20261111T133150Z-ec2-4-net-new-causes-resources-leak-across.md
Issue-Related: 20261104T142958Z-ec2-regional-endpoints-share-one-store-cross-region.md

# ec2: launch templates and VPC endpoints leak and collide across Regions

## Operation
DescribeLaunchTemplates, DescribeLaunchTemplateVersions, DescribeVpcEndpoints

## Description
VPCs, subnets, security groups, route tables, instances, network interfaces, snapshots, internet gateways, Elastic IPs, NAT gateways and key pairs were already scoped to the Region a request is signed for. Launch templates and VPC endpoints were not: every regional endpoint read and resolved the account's whole store as its own. This is the part of cause 1 of `issues/things-that-do-not-work/20261111T133150Z-ec2-4-net-new-causes-resources-leak-across.md` and of `issues/things-that-do-not-work/20261104T142958Z-ec2-regional-endpoints-share-one-store-cross-region.md` that covers these two kinds. Both issues bundle other causes, so they stay open.

AWS: launch templates and VPC endpoints are Regional. A Describe call in Region B does not return Region A's resources, whether unfiltered, filtered, or by id or name. Naming Region A's resource in Region B is refused with that kind's not-found code: `InvalidLaunchTemplateId.NotFound` by id or `InvalidLaunchTemplateName.NotFoundException` by name for a template, and `InvalidVpcEndpointId.NotFound` for an endpoint. A launch template name is unique within one Region only, so `CreateLaunchTemplate(LaunchTemplateName=x)` succeeds in both A and B.

Emulator (before the fix):
- In Region B, `DescribeLaunchTemplates`, `DescribeLaunchTemplateVersions` and `DescribeVpcEndpoints` listed Region A's resources, and lookups by id or name from B succeeded.
- Calls from B modified, versioned, tagged, deleted and launched from A's resources.
- `CreateLaunchTemplate` with a name Region A already held failed in Region B with `InvalidLaunchTemplateName.AlreadyExistsException`.
- Found with CloudFS over infragen's large environment: each Region's `ec2/launch-templates` and `ec2/vpc-endpoints` folders listed every Region's resources.

Fix (EC2 state and handlers):
- Launch templates: `LaunchTemplateRecord` now records the Region it was created in (`insert_launch_template_in_region`, which `CreateLaunchTemplate` uses).
  - `insert_launch_template` keeps its signature for other services' seeders. A template stored that way is unplaced and is seen from every Region, as before.
  - Name uniqueness and the `ClientToken` replay of `CreateLaunchTemplate` are per Region.
  - These resolve templates only within the request's Region: DescribeLaunchTemplates, DescribeLaunchTemplateVersions, CreateLaunchTemplateVersion, ModifyLaunchTemplate, DeleteLaunchTemplate and DeleteLaunchTemplateVersions, plus the templates named by RunInstances, CreateFleet, RequestSpotFleet/ModifySpotFleetRequest, EnableFastLaunch and DescribeImageReferences.
  - `resolve_launch_template_id` takes the Region. `launch_template_id_for_name` stays account-wide for Amazon EC2 Auto Scaling, and EC2 requests use `launch_template_id_for_name_in_region`.
- VPC endpoints: an endpoint's Region is its VPC's (`vpc_endpoint_is_in_region`). These are scoped to the request's Region:
  - DescribeVpcEndpoints, DescribeVpcEndpointAssociations, ModifyVpcEndpoint and DeleteVpcEndpoints (an endpoint of another Region is reported in `Unsuccessful` as `InvalidVpcEndpoint.NotFound`);
  - the `ClientToken` replay of CreateVpcEndpoint;
  - the endpoint named by CreateVpcEndpointConnectionNotification and CreateTrafficMirrorTarget(GatewayLoadBalancerEndpointId).
- CreateTags and DeleteTags refuse a launch template or VPC endpoint id of another Region (`resource_is_of_another_region`). A VPC endpoint id that names no endpoint, or another Region's, is now refused with `InvalidVpcEndpointId.NotFound` instead of `InvalidID`.

Covered by `services/service-com-amazonaws-ec2-amazonec2/tests/all/region_scope_launch_templates_vpc_endpoints.rs`.

Not covered:
- DescribeTags, which reports tags across Regions for every kind.
- Amazon EC2 Auto Scaling and other services that read the launch template store directly.
- The `ClientToken` maps, which are still account-wide: the same token used in two Regions points at the later template.
- A `CreateRoute` target of another Region's endpoint, which is refused as an endpoint of another network rather than as not found.

## Steps to Reproduce
1. `CreateLaunchTemplate(LaunchTemplateName=x)` in us-east-1. Then in eu-north-1, `DescribeLaunchTemplates` unfiltered and with `Filter launch-template-name=x` should return nothing. `LaunchTemplateId.1=<id>` should fail with `InvalidLaunchTemplateId.NotFound`, and `LaunchTemplateName.1=x` with `InvalidLaunchTemplateName.NotFoundException`.
2. In eu-north-1, `RunInstances(LaunchTemplate.LaunchTemplateId=<id>)`, `ModifyLaunchTemplate`, `CreateLaunchTemplateVersion`, `DeleteLaunchTemplate` and `CreateTags` on the template should each fail with `InvalidLaunchTemplateId.NotFound`.
3. `CreateLaunchTemplate(LaunchTemplateName=x)` in eu-north-1 should succeed. Each Region should then describe only its own template under `x`.
4. Run `CreateVpc` and then `CreateVpcEndpoint(ServiceName=com.amazonaws.us-east-1.s3, VpcEndpointType=Gateway)` in us-east-1. In eu-north-1, `DescribeVpcEndpoints` should not list the endpoint, and `VpcEndpointId.1=<id>` should fail with `InvalidVpcEndpointId.NotFound`. `DeleteVpcEndpoints` there should report it in `Unsuccessful`.
