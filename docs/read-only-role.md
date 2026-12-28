# The read-only role

A user or team can be given access to an environment, or to an environment group, as a **read-only
user** instead of a standard user: *Environments > (environment) > Manage access*, or the *Access* tab
of a group. The role of an existing access can be changed there too.

## What it allows

The user sees the resources they would see as a standard user, with their details, logs and
statistics. The server refuses everything else, in the UI as well as with an access token and through
MCP:

- every change, including the ownership of a resource
- consoles, exec and attach
- Kubernetes secrets, and Helm releases, which Kubernetes stores in secrets
- downloads: container and volume files, container exports and images
- the webhook of a stack

A change of the role applies to the next request. Pages that are already open have to be reloaded to
hide or show the buttons.

## Which role applies

The first of these that gives access decides: the user on the environment, the user on the group, a
team on the environment, a team on the group. If several teams give access at the same level,
read-only wins. The *Roles* page shows the result for every user.

## What to know before relying on it

- **Environment variables of containers stay visible**, and with them the passwords that are passed
  that way.
- A console that is open when the role changes stays open until it is closed.
- Somebody who knows the webhook of a stack from before can still call it. Change its URL in the
  stack.
- Stacks that update automatically keep doing so when their author becomes read-only. The log has a
  warning for each update.
- The server does not know the environment of a single container or volume. A user who is read-only in
  one environment therefore can't change the ownership of these in any environment.
- The official Portainer image ignores the role: see
  [Moving an existing Portainer to this fork](migrating-to-the-fork.md).
