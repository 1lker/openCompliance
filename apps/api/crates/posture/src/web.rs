//! How a web address answers: over plain HTTP, and to callers without a sign-in.

/// Whether a CloudFront behavior with this viewer protocol policy answers over plain HTTP. None
/// for a policy that is not known here.
/// https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_DefaultCacheBehavior.html
pub fn answers_plain_http(viewer_protocol_policy: &str) -> Option<bool> {
    match viewer_protocol_policy {
        "https-only" | "redirect-to-https" => Some(false),
        "allow-all" => Some(true),
        _ => None,
    }
}

/// Whether a Lambda function URL with this auth type answers anyone who has it. None for a type
/// that is not known here.
/// https://docs.aws.amazon.com/lambda/latest/dg/urls-auth.html
pub fn function_url_is_open(auth_type: &str) -> Option<bool> {
    match auth_type {
        "AWS_IAM" => Some(false),
        "NONE" => Some(true),
        _ => None,
    }
}
