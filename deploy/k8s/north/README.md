# CubePod "north" 部署套件：k3s + Kata Containers + OpenEBS LVM-LocalPV

把一台裸机（或虚拟机）变成可运行 CubePod sandbox 的节点，全部脚本幂等、可重复执行。已在以下环境完整验证：

| 组件 | 版本 |
| :--- | :--- |
| OS | Ubuntu 26.04（24.04 LTS 同样适用） |
| k3s | v1.37.2+k3s1（containerd 2.3.7） |
| Kata Containers | 4.4.0（通过 `kata-deploy` Helm chart，`kata-qemu`，guest kernel 6.18） |
| 存储 | OpenEBS LVM-LocalPV 1.4.0，专用块设备 → VG `cubepod-vg` |
| CubePod | chart 0.8.1，`3Gi rootfs + 5Gi workspace` Block PVC，每 sandbox 占 8G VG |

## 架构一览

```
┌─────────────────────── k3s 节点 ───────────────────────────────┐
│  cubepod-system:  gateway (NodePort 32380)  controller          │
│  cubepod-workloads:                                            │
│    ┌─ Pod (runtimeClass: kata-qemu, 一个 microVM) ─────────┐   │
│    │  initContainer podd-installer → /opt/cubepod/bin        │   │
│    │  container sandbox  ← /dev/cubepod-rootfs (Block PVC)   │   │
│    │                    ← /dev/cubepod-workspace (Block PVC) │   │
│    │    podd-init: mkfs + overlay + pivot_root → podd       │   │
│    │  container egress  ← nftables 劫持 DNS/80/443 (共享 netns)│  │
│    │    MITM 解密 → 审计 → headerOps → 上游代理/直连         │   │
│    └─────────────────────────────────────────────────────────┘   │
│  openebs:  lvm-controller + lvm-node  ──→  cubepod-vg (LVM)      │
│  kata-system: kata-deploy（一次性安装，完成后只剩 /opt/kata）   │
└─────────────────────────────────────────────────────────────────┘
```

## 快速开始（单节点）

```bash
# 0. 前置：root、磁盘 /dev/sdb（空白）、网络可达 ghcr.io / registry.k8s.io
sudo apt-get install -y lvm2 curl python3   # verify.sh 用 python3 解析 JSON
curl -fsSL https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | sudo bash

# 1. 节点检查 + 建 VG（--setup-vg 会擦盘，只在首次执行）
sudo CUBEPOD_DISK=/dev/sdb CUBEPOD_SETUP_VG=1 bash deploy/k8s/north/00-preflight.sh

# 2. k3s（已有集群可跳过）
sudo bash deploy/k8s/north/01-install-k3s.sh
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml

# 2b. 宿主机 DNS 对 EDNS0 有问题时（VMware NAT 常见），修 CoreDNS
sudo cp deploy/k8s/north/coredns-forward.yaml /var/lib/rancher/k3s/server/manifests/
sudo kubectl -n kube-system rollout restart deploy/coredns

# 3. Kata（helm 自动注册 containerd handler，含 privileged_without_host_devices）
sudo bash deploy/k8s/north/02-install-kata.sh

# 4. OpenEBS LVM + StorageClass cubepod-lvm-block
sudo bash deploy/k8s/north/03-install-openebs-lvm.sh

# 5. CubePod（本地构建镜像 → ctr import → helm install）
sudo CUBEPOD_NODE_SSH="$USER@<node-ip>" bash deploy/k8s/north/04-install-cubepod.sh

# 6. 全链路验证（23 项：RuntimeClass / Block PVC / pivot_root / DNS / HTTP / MITM / headerOps）
sudo bash deploy/k8s/north/05-verify.sh
```

## 各脚本说明

### `00-preflight.sh`
- 检查 `/dev/kvm`、CPU `vmx/svm`、`lvm2`/`kubectl`/`helm`、`overlay`/`kvm` 模块
- `CUBEPOD_SETUP_VG=1 CUBEPOD_DISK=/dev/sdb`：`wipefs` → `pvcreate` → `vgcreate cubepod-vg`
- 校验 VG 剩余空间（默认 ≥20G；每个 sandbox 占 3G+5G，`warmPool.replicas` 会额外占用）
- **DNS 预检**：用 `dig` 带 EDNS0 查一次公网域名。Go resolver（egress 用）总是带 EDNS0，如果上游 DNS 对此返回 malformed（VMware NAT 的 `172.16.x.2` 就是这样），sandbox 里所有域名解析会 `no such host`。预检会提示你应用 `coredns-forward.yaml`

### `01-install-k3s.sh`
- 官方脚本安装，固定版本 `v1.37.2+k3s1`，`--write-kubeconfig-mode=644`
- 已装则跳过

### `02-install-kata.sh`
- `helm upgrade --install kata-deploy oci://ghcr.io/kata-containers/kata-deploy-charts/kata-deploy --version 4.4.0 --set k8sDistribution=k3s`
- kata-deploy 的 DaemonSet 把 `/opt/kata/bin`、guest kernel、`configuration-*.toml` 写到节点，并在 `/var/lib/rancher/k3s/agent/etc/containerd/config-v3.toml.d/kata-deploy.toml` 注册所有 handler（**自带 `privileged_without_host_devices = true`**，不需要再跑 `configure-containerd-kata.sh`）
- DaemonSet 完成后自动退出；脚本轮询 `/opt/kata/bin/containerd-shim-kata-v2` 出现即成功

### `03-install-openebs-lvm.sh`
- `kubectl apply -f deploy/k8s/openebs-lvm-operator.yaml`（namespace `openebs`，已去掉上游的 nodeSelector）
- `kubectl apply -f deploy/k8s/cubepod-lvm-sc.yaml`（`cubepod-lvm-block` → `volgroup: cubepod-vg`）
- VG 名不是 `cubepod-vg` 时自动 sed 生成临时 SC

### `04-install-cubepod.sh`
- `CUBEPOD_IMAGE_SOURCE=local`（默认）：本机 `docker build` 5 个镜像 → `docker save | ssh | ctr -n k8s.io images import` → helm 用 `pullPolicy: Never`
- `CUBEPOD_IMAGE_SOURCE=registry`：不构建、不打包本地 chart，直接安装 fork 发布的 OCI chart 并拉取 release 镜像（`oci://ghcr.io/inspiringz/charts/cubepod` + `ghcr.io/inspiringz/cubepod-*:v0.8.1-fork.N`），例如 `CUBEPOD_IMAGE_SOURCE=registry CUBEPOD_IMAGE_TAG=v0.8.1-fork.1`；可用 `CUBEPOD_IMAGE_OWNER` / `CUBEPOD_IMAGE_REGISTRY` / `CUBEPOD_CHART_VERSION` 覆盖
- `CUBEPOD_IMAGE_TAG` 非 `dev` 时自动覆盖各组件 tag
- **先验证再打 tag**：`main` 每次 push 会由 `main-build.yml` 构建 `main-<sha7>` 镜像和 `<upstream>-dev.<时间戳>` chart（仅 amd64）。测试时用 `CUBEPOD_IMAGE_SOURCE=registry CUBEPOD_IMAGE_TAG=main-<sha7> CUBEPOD_CHART_VERSION=<见 Actions run summary> ./04-install-cubepod.sh`，`05-verify.sh` 全绿后再打 `v0.8.1-fork.N` tag 发版
- 发布新镜像版本见 [docs/fork-releasing.md](../../../docs/fork-releasing.md)

### `05-verify.sh`
创建一个真实 sandbox 跑 23 项检查，结束后**通过 API 删除**（直接删 Pod 会留下孤儿 PVC/LV）。覆盖：节点 Ready、RuntimeClass、StorageClass、VG 空间、controller/gateway、CA Secret、seeded 模板尺寸、Kata runtime、双容器、Block PVC、LV、`persistent OverlayFS root active`（真 pivot_root）、egress 启动、DNS、HTTP、HTTPS+MITM issuer、headerOps、recorder URL、egress metrics。

## values.yaml 关键项

| 路径 | 本套件取值 | 说明 |
| :--- | :--- | :--- |
| `runtime.runtimeClassName` | `kata-qemu` | 也可用 `kata-clh`（Cloud Hypervisor，启动更快） |
| `runtime.poddInjectorImage` | `cubepod-local/podd:dev` | initContainer 注入 podd-init/podd |
| `runtime.defaultSandboxImage` | `cubepod-local/sandbox:dev` | seeded 模板镜像（ubuntu:24.04 + ca-certificates/curl/git，`images/sandbox/`） |
| `storage.storageClassName` | `cubepod-lvm-block` | |
| `warmPool.replicas` | 1 | 每个 warm replica 常驻 8G VG |
| `egress.enabled/transparent` | true | nftables 透明劫持 |
| `egress.recorder.serverHosts` | `cubepod-traffic-recorder...` | controller 签 recorder 服务端证书的 SAN；用 fake-recorder 测试时改成 `fake-recorder.cubepod-system.svc,...` |
| `gateway.service.nodePort` | 32380 | |
| `volumes.enabled` | false | E2B volumes 需 RWX，LVM-LocalPV 只有 RWO |

## 关于镜像

本地模式用 `cubepod-local/*:dev` + `pullPolicy: Never`。如果换了 tag 但 Pod 没拉新镜像：`ctr -n k8s.io images import` 不会覆盖**同名 tag 已存在**的镜像——先 `sudo -n crictl rmi docker.io/cubepod-local/gateway:dev` 再 import，或者换 tag。

## 验证审计投递（可选）

```bash
# values.yaml 的 egress.recorder.serverHosts 改成 fake-recorder.cubepod-system.svc 后 helm upgrade
kubectl apply -f deploy/k8s/north/fake-recorder.yaml
kubectl -n cubepod-system logs deploy/fake-recorder -f
# 给模板开审计 + headerOps
kubectl patch podtemplates.cubepod.io base -n cubepod-workloads --type=merge -p '{"spec":{"networkPolicy":{
  "defaultAction":"Allow",
  "headerOps":[{"action":"set","header":"User-Agent","value":"CubePod-Audit/1.0"}],
  "trafficAudit":{"enabled":true,"recorderUrl":"https://fake-recorder.cubepod-system.svc:9443/v1/records","recordBodies":true}}}}'
```

## 多节点注意

- `00`/`02`/`03` 在**每个**要跑 sandbox 的节点上执行；`01` 只在 server
- kata-deploy 默认装到所有节点；只想装到部分节点用 `CUBEPOD_KATA_NODES=label=value`
- LVM-LocalPV 是**本地**存储：PVC 绑定在哪个节点，Pod 就调度回那个节点（单节点无感知）
- `04` 的 `CUBEPOD_NODE_SSH` 只能把镜像推到一台；多节点要么各自 import，要么切 `CUBEPOD_IMAGE_SOURCE=registry`

## 常见坑（都是真机踩过的）

| 现象 | 原因 | 处理 |
| :--- | :--- | :--- |
| sandbox 里 `no such host`，egress 日志 `lookup ... no such host` | 宿主机 DNS 对 EDNS0 回 malformed；或 kubelet 把宿主机 `search localdomain` 合并进 pod 让 Go resolver 遇 NODATA 停止搜索 | `coredns-forward.yaml`；`egress-init.sh` 已自动裁剪非 `cluster.local` 的 search 域 |
| sandbox 里 DNS 超时（不是 no such host） | Kata guest 内 nft `redirect` 的 UDP 回包 conntrack 不匹配 | `egress-init.sh` 已改为 `dnat ip to 127.0.0.1` + DNS listener 绑 loopback（CEP-0032 "Kata Guest Specifics"） |
| helm install 后没有 seeded 模板 | CRD 刚建 storage 还在初始化（429），旧版静默吞错 | 已修：controller/gateway 启动时有界重试并打日志；确认 `cubepod-workloads` namespace 存在 |
| `helm uninstall` 后 `cubepod-workloads` 消失，再 install 不重建 | Helm 三向合并认为 manifest 里有但集群没有的资源"不需要动" | `kubectl create ns cubepod-workloads`（`04` 脚本已自动处理） |
| VG 满了 `no vg available to serve volume request` | 直接 `kubectl delete pod` 删 sandbox → PVC/LV 孤儿 | 永远用 `DELETE /sandboxes/{id}`；孤儿用 `kubectl delete pvc -l pod.cubeplex.ai/box=<id>` 清 |
| Kata pod 起不来，`/dev/full: EEXIST` | containerd handler 没有 `privileged_without_host_devices` | kata-deploy 自带；手工装 Kata 用 `deploy/k8s/kata/configure-containerd-kata.sh` |
| CoreDNS CrashLoop `cannot serve dns://.:53` / `Unknown directive '.'` | `coredns-custom` 写成了 `*.server` 或 `.override` 里放了 server block | `.override` 里只能放指令（`forward . 8.8.8.8 1.1.1.1`） |
| HTTPS 返回 000 / 证书错误 | 镜像里没有 `ca-certificates`，podd-init 无法合并 MITM CA | 用 `images/sandbox/Dockerfile` 构建的镜像，或自带 ca-certificates |
