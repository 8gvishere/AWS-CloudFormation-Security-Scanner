# Security rule catalogue (version 1.0.0)

Each rule is a narrow **template-declaration policy check**, not a determination of effective deployed security posture. Rule severity is a fixed policy classification, not a calculated CVSS value. A PASS is limited to the declared values the checker understands. A REVIEW asks a human to resolve relevant intrinsic functions and account context. False-positive and false-negative behavior is discussed in `TESTING_AND_EVALUATION.md`.

| ID | Resource(s) | Literal predicate that FAILs | Severity |
|---|---|---|---|
| NET-01 | `AWS::EC2::SecurityGroup` | Ingress from `0.0.0.0/0` permits TCP/22 (including ranges or all protocols) | HIGH |
| NET-02 | `AWS::EC2::SecurityGroup` | Ingress from `::/0` permits TCP/22 | HIGH |
| NET-03 | `AWS::EC2::SecurityGroup` | Public IPv4 or IPv6 ingress permits TCP/3389 | HIGH |
| NET-04 | `AWS::EC2::SecurityGroup` | Public IPv4 or IPv6 ingress explicitly permits `IpProtocol: -1` | CRITICAL |
| NET-05 | `AWS::EC2::SecurityGroupIngress` | Standalone IPv4 ingress permits TCP/22 from `0.0.0.0/0` | HIGH |
| IAM-01 | IAM ManagedPolicy/Policy/Role/User/Group | Allow with Action `*` and Resource `*` | CRITICAL |
| IAM-02 | IAM ManagedPolicy/Policy/Role/User/Group | Allow with selected service wildcard `service:*` and Resource `*` | HIGH |
| S3-01 | `AWS::S3::Bucket` | Missing/false one of four explicit bucket PublicAccessBlock flags | MEDIUM |
| S3-02 | `AWS::S3::Bucket` | Explicit `PublicRead` or `PublicReadWrite` canned ACL | HIGH |
| S3-03 | `AWS::S3::BucketPolicy` | Unconditional Allow, wildcard principal, sensitive S3 actions | HIGH |
| LOG-01 | `AWS::CloudTrail::Trail` | Explicit `IsLogging: false` | HIGH |
| LOG-02 | `AWS::CloudTrail::Trail` | Missing or false `EnableLogFileValidation` | MEDIUM |

**NET:** `0.0.0.0/0` and `::/0` are public CIDR comparisons, not arbitrary string matches. Private networks like `10.0.0.0/8` are not treated as internet-wide. Values from `Ref` or `Fn::If` are not evaluated. All-protocol ingress also implies SSH and RDP, so multiple related findings may be reported. NET-05 specifically covers standalone ingress declarations while NET-01 covers inline ingress.

**IAM:** The project inspects selected policy documents and inline policy statements, not effective permissions. It does not resolve policy variables, permissions boundaries, SCPs, policy conditions, policy attachment effects, or `NotAction` semantics. `NotAction` and `NotResource` are marked REVIEW where applicable. IAM-02 covers `iam:*`, `ec2:*`, `s3:*`, `kms:*`, `lambda:*`, `cloudformation:*`, and `sts:*`. IAM-01 and IAM-02 are deliberately separate checks. A literal wildcard match is a potential risk even when other controls constrain actual access.

**S3:** Missing bucket-level public-access-block declarations violate the scanner's **explicit declaration requirement**, but AWS account-level access blocks and service defaults may provide protection. Similarly, a public canned ACL declaration does not prove effective exposure; S3 ownership settings can disable ACL effects. S3-03 is a structural check only, and conditions requiring account or partition context are not evaluated. An unresolved `Resource` ARN on an otherwise clearly public statement does not stop the checker identifying an explicit wildcard principal.

**CloudTrail:** In CloudFormation, `IsLogging` is a **required** property. If it is missing, LOG-01 returns REVIEW because the template may be invalid rather than conclusively disabled. The correct CloudFormation field for log file integrity validation is **`EnableLogFileValidation`**, not the CloudTrail API response field `LogFileValidationEnabled`. `EnableLogFileValidation` defaults to false in the CloudFormation resource definition.

## Interpretation guidance

- FAIL: matched a particular declared policy problem; **not a verified runtime vulnerability**.
- PASS: rule found no violation among supported literal inputs; **not a security guarantee**.
- REVIEW: dynamic input, conditional resource, or other relevant uncertainty prevents a safe conclusion.
- NOT_APPLICABLE: the check is relevant to the resource family, but no applicable policy element exists in that resource.

## References

- [EC2 security group](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ec2-securitygroup.html)
- [IAM ManagedPolicy](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-iam-managedpolicy.html)
- [S3 bucket](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-s3-bucket.html)
- [CloudTrail trail](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cloudtrail-trail.html)
