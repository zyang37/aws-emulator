Issue-Severity: HIGH
Issue-Shape-Id: com.amazonaws.apigatewayv2#ApiGatewayV2
Issue-Commit: b77f2167bb6e961d2d908aaba863f7191c5c1322

# apigatewayv2: APIs leak across Regions

> _Note: this issue was identified against the code base at commit `b77f2167bb6e961d2d908aaba863f7191c5c1322`. If you are an issue fixer working on this, the code base you are currently working in can have drifted, so you might need to trace the issue back to the current code base._

## Operation
GetApis, GetApi, UpdateApi, DeleteApi, and every operation addressed by an ApiId

## Description
API Gateway v2 kept every api in one account-wide store, and every regional endpoint read and resolved it as its own. The record already carried the Region it was created in (`Api::region`), but nothing read it.

AWS: an HTTP or WebSocket api is a Regional resource. `GetApis` in Region B does not return Region A's apis. Naming Region A's ApiId in Region B is refused with `NotFoundException` "Invalid API identifier specified {account}:{ApiId}", the same answer an id no api ever carried gets. This applies to the api itself and to every child it owns. The 600-api quota is per account per Region.

Emulator (before the fix):
- `GetApis` in every Region listed every Region's apis. Cloud Control's `ListResources` for `AWS::ApiGatewayV2::Api` did too, because it reads through `GetApis`.
- By-id reads, writes and deletes from Region B acted on Region A's api: GetApi, UpdateApi, DeleteApi, ExportApi, ReimportApi, and the route, integration, stage, deployment, authorizer, model, route-response, integration-response and CORS calls.
- `GetTags` and `UntagResource` resolved an api's ARN, or its stage's, whatever Region the request was signed for.
- The api quota counted the apis of all Regions together.

Fix (API Gateway v2 state and handlers):
- One Region-scope reading lives in `state.rs`: `api_in_region` and `api_in_region_mut` (the lookup), `apis_in_region` (the listing) and `api_count_in_region` (the quota). They are free functions over the `apis` map, so a handler holding one api still borrows only that field.
- Every control-plane operation that names an api by id now resolves it only within the Region of the request's SigV4 scope. An id of another Region gets the unknown-id `NotFoundException`, and a refused write changes nothing.
- `GetApis` pages over the request Region's apis only, in the same key order.
- `DeleteApi` removes nothing outside the request's Region.
- `CreateApi` and `ImportApi` weigh `MAX_APIS` against the request Region's apis.
- `tags_of` and `tags_of_mut` take the request Region. An api or stage ARN of another Region is "Resource was not found" to `GetTags` and `UntagResource`.
- Cloud Control's `AWS::ApiGatewayV2::Api` provider already signs its in-process calls for the Cloud Control request's Region, so `ListResources`, `GetResource`, update and delete are now scoped as well.

Covered by `services/service-com-amazonaws-apigatewayv2-apigatewayv2/tests/all/region_scope_apis.rs`, and by `services/service-com-amazonaws-cloudcontrol-cloudapiservice/tests/all/` for the Cloud Control listing.

Not covered:
- Custom domain names, and the API mappings under them. They are keyed by name across the whole account, so scoping them properly needs a (Region, name) key: AWS lets the same name exist in several Regions.
- VPC links, whose records carry no Region.
- The data plane (`execute-api` invokes and the WebSocket connections endpoint), which resolves an api by its endpoint host.
- The portal REST-endpoint page check (`state/rest_endpoint.rs`).

## Steps to Reproduce
1. CreateApi(ProtocolType=HTTP) in us-east-1, and another in eu-north-1. Call GetApis in each Region. Expect each to report only its own api.
2. Call GetApi, UpdateApi and DeleteApi in eu-north-1 with the us-east-1 ApiId. Do the same for GetRoutes, CreateRoute, GetStages, CreateStage and GetIntegrations. Expect `NotFoundException` "Invalid API identifier specified 000000000000:<id>" for each, and expect GetApi in us-east-1 to report the api unchanged.
3. Call GetTags in eu-north-1 for `arn:aws:apigateway:us-east-1::/apis/<id>`. Expect `NotFoundException`.
