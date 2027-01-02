# Allowed image sources

An administrator can restrict, for each Docker environment, from where the images come that are
started through Portainer: *(environment) > Host > Setup* (*Swarm > Setup* for a Swarm), section
*Image policy*.

| Mode | An image from another source |
| --- | --- |
| Off (default) | is started as always |
| Warn | is started, with a warning on the screen and an entry in the activity log |
| Block | is refused with a message that names the image and the allowed sources, and logged |

The policy applies to **everyone, administrators included**, in the UI as well as with an access
token, through MCP, through webhooks and for automatic updates. Only administrators can change it, and
a change is logged too. Start with *Warn*: the activity log then shows what *Block* would refuse.

## The sources

A source is a registry host, with an optional path. A path covers itself and everything below it.

| Source | Allows | Does not allow |
| --- | --- | --- |
| `registry.example.com:5000/team` | `registry.example.com:5000/team/app:1` | `registry.example.com:5000/team-b/app`, `registry.example.com/team/app` |
| `registry.example.com` | everything from this host | the same host with a port |
| `docker.io/library` | `nginx`, `docker.io/nginx:1` and other official images | `grafana/grafana` |
| `docker.io/grafana` | `grafana/grafana` | `nginx` |

If Portainer itself or its agent is updated through Portainer, allow the source of their images as
well.

## What is checked

- containers: create, duplicate and edit, recreate, and the webhook of a container
- stacks: create, update, redeploy, start, migrate, webhooks and automatic updates from Git
- Swarm services: create, update, roll back, forced update and webhooks
- Edge stacks: when they are saved, and again when an environment fetches them
- Podman: containers, pods, and `play kube`, which is always refused in *Block* mode

Running containers go on, and an existing container can still be started, stopped and restarted.
Scaling a service and updating it without changing its image are not checked either.

**A name is not enough.** Every image can be built, tagged, committed or loaded under an allowed name.
For an image that is already on the host, Portainer therefore looks at the digests that Docker keeps
of the registries it came from. With the containerd image store, where Docker makes up a digest for
every tag, Portainer asks the registry whether it has the image. If the registry does not answer, the
image is not allowed. An image that is given by its ID is judged in the same way. Services with
`build:` in a Compose file are not allowed, as there is no source for what they build.

## What is not checked

- **Containers that have the Docker socket**, such as CI runners and management tools, and commands on
  the host. They talk to Docker directly, and Portainer does not see it. Keep the socket away from
  containers that don't need it.
- Pulling, building, tagging and loading images. Only starting them is restricted.
- What an allowed image contains, and what it was built from. Who can push to an allowed source decides
  what runs.
- The origin of images on Swarm nodes and Edge environments. Only the name is checked there, because
  each node has images of its own. An image ID is refused.
- Edge jobs, which are scripts that run on the host, and Edge stacks that are already deployed.
- Docker plugins that are installed as such, and the `rootfs` option of Podman.
- Kubernetes environments.

## What to know before blocking

- A stack is checked by name first, and refused with a message. An image that turns out to be local
  only is found during the deployment: the stack then shows the error, and the activity log has it.
- The webhook of a container or service answers 403 without the allowed sources, since whoever has its
  address can call it.
- MCP clients and scripts get the message of a refusal, but have to read the `X-Portainer-Warning`
  header of the response to see a warning.
- With the containerd image store, images can't be started through Portainer while their registry is
  down. Existing containers can.
