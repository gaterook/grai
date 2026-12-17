/**
 * SSH connector ({@code ssh}), report 06, ARCHITECTURE.md A23, docs/ssh.md.
 *
 * <p>{@code ssh_run} runs saved runbooks with typed parameters (a read-only runbook runs at once, any other always
 * waits for approval); {@code ssh_exec} runs one shell command line and is always a mutation. The Docker tools
 * ({@link com.gaterook.connectors.ssh.DockerTools}) list, inspect and read the logs of the host's containers and, after
 * approval, start, stop or restart one; the file tools ({@link com.gaterook.connectors.ssh.FileTools}) list a folder,
 * read a text file (Approval by default) and, after approval, write one atomically. {@code ssh_docker_action} and
 * {@code ssh_write_file} need what {@code ssh_exec} needs. Exec channels and the {@code direct-tcpip} channel to a
 * Docker API address only: no shell, PTY, SFTP, agent or X11 forwarding.
 */
package com.gaterook.connectors.ssh;
