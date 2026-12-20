/*
 ============================================================================
 Name        : hev-config.c
 Author      : Heiher <r@hev.cc>
 Copyright   : Copyright (c) 2017 - 2023 hev
 Description : Config
 ============================================================================
 */

#include <yaml.h>
#include <stdio.h>
#include <stdlib.h>
#include <arpa/inet.h>
#include <hev-socks5.h>

#include "hev-logger.h"
#include "hev-config.h"
#include "hev-config-const.h"

static unsigned int workers;
static HevConfigServer srv;
static char tcp_address[256];
static char tcp_port[8];
static char udp_address[256];
static char udp_port[8];
static HevConfigDNS *dns_list;
static int dns_count;

static char log_file[1024];
static char pid_file[1024];
static int task_stack_size;
static int udp_recv_buffer_size;
static int udp_copy_buffer_nums;
static int connect_timeout;
static int tcp_read_write_timeout;
static int udp_read_write_timeout;
static int udp_new_timeout;
static int limit_nofile;
static int log_level;

static int
hev_config_parse_main (yaml_document_t *doc, yaml_node_t *base)
{
    yaml_node_pair_t *pair;

    if (!base || YAML_MAPPING_NODE != base->type)
        return -1;

    for (pair = base->data.mapping.pairs.start;
         pair < base->data.mapping.pairs.top; pair++) {
        yaml_node_t *node;
        const char *key, *value;

        if (!pair->key || !pair->value)
            continue;

        node = yaml_document_get_node (doc, pair->key);
        if (!node || YAML_SCALAR_NODE != node->type)
            break;
        key = (const char *)node->data.scalar.value;

        node = yaml_document_get_node (doc, pair->value);
        if (!node || YAML_SCALAR_NODE != node->type)
            break;
        value = (const char *)node->data.scalar.value;

        if (0 == strcmp (key, "workers"))
            workers = strtoul (value, NULL, 10);
    }

    if (!workers)
        workers = 1;

    return 0;
}

static int
hev_config_parse_server (yaml_document_t *doc, yaml_node_t *base,
                         const char *sec, HevConfigServer *srv)
{
    yaml_node_pair_t *pair;
    static char _user[256];
    static char _pass[256];
    const char *addr = NULL;
    const char *port = NULL;
    const char *udpm = NULL;
    const char *udpa = NULL;
    const char *user = NULL;
    const char *pass = NULL;
    const char *mark = NULL;
    const char *pipe = NULL;
    const char *tfso = NULL;
    const char *atype = NULL;

    if (!base || YAML_MAPPING_NODE != base->type || !srv)
        return -1;

    for (pair = base->data.mapping.pairs.start;
         pair < base->data.mapping.pairs.top; pair++) {
        yaml_node_t *node;
        const char *key, *value;

        if (!pair->key || !pair->value)
            continue;

        node = yaml_document_get_node (doc, pair->key);
        if (!node || YAML_SCALAR_NODE != node->type)
            break;
        key = (const char *)node->data.scalar.value;

        node = yaml_document_get_node (doc, pair->value);
        if (!node || YAML_SCALAR_NODE != node->type)
            break;
        value = (const char *)node->data.scalar.value;

        if (0 == strcmp (key, "port"))
            port = value;
        else if (0 == strcmp (key, "address"))
            addr = value;
        else if (0 == strcmp (key, "domain-address-type"))
            atype = value;
        else if (0 == strcmp (key, "udp"))
            udpm = value;
        else if (0 == strcmp (key, "udp-address"))
            udpa = value;
        else if (0 == strcmp (key, "pipeline"))
            pipe = value;
        else if (0 == strcmp (key, "username"))
            user = value;
        else if (0 == strcmp (key, "password"))
            pass = value;
        else if (0 == strcmp (key, "mark"))
            mark = value;
        else if (0 == strcmp (key, "tcp-fastopen"))
            tfso = value;
    }

    if (!port) {
        fprintf (stderr, "Can't found %s.port!\n", sec);
        return -1;
    }

    if (!addr) {
        fprintf (stderr, "Can't found %s.address!\n", sec);
        return -1;
    }

    if ((user && !pass) || (!user && pass)) {
        fprintf (stderr, "Must be set both username and password %s!\n", sec);
        return -1;
    }

    strncpy (srv->addr, addr, 256 - 1);
    srv->port = strtoul (port, NULL, 10);

    if (atype) {
        if (0 == strcmp (atype, "ipv4"))
            srv->addr_family = HEV_SOCKS5_ADDR_FAMILY_IPV4;
        else if (0 == strcmp (atype, "ipv6"))
            srv->addr_family = HEV_SOCKS5_ADDR_FAMILY_IPV6;
    }

    if (pipe && (strcasecmp (pipe, "true") == 0))
        srv->pipeline = 1;

    if (udpm && (strcasecmp (udpm, "udp") == 0))
        srv->udp_in_udp = 1;

    if (udpa)
        strncpy (srv->udp_addr, udpa, 256 - 1);

    if (user && pass) {
        strncpy (_user, user, 256 - 1);
        strncpy (_pass, pass, 256 - 1);
        srv->user = _user;
        srv->pass = _pass;
    }

    if (mark)
        srv->mark = strtoul (mark, NULL, 0);

    if (tfso)
        srv->fastopen = (0 == strcasecmp (tfso, "true")) ? 1 : 0;

    return 0;
}

static int
hev_config_parse_addr (yaml_document_t *doc, yaml_node_t *base, const char *sec,
                       char *addrbuf, char *portbuf)
{
    yaml_node_pair_t *pair;
    const char *addr = NULL;
    const char *port = NULL;

    if (!base || YAML_MAPPING_NODE != base->type)
        return -1;

    for (pair = base->data.mapping.pairs.start;
         pair < base->data.mapping.pairs.top; pair++) {
        yaml_node_t *node;
        const char *key, *value;

        if (!pair->key || !pair->value)
            continue;

        node = yaml_document_get_node (doc, pair->key);
        if (!node || YAML_SCALAR_NODE != node->type)
            break;
        key = (const char *)node->data.scalar.value;

        node = yaml_document_get_node (doc, pair->value);
        if (!node || YAML_SCALAR_NODE != node->type)
            break;
        value = (const char *)node->data.scalar.value;

        if (0 == strcmp (key, "port"))
            port = value;
        else if (0 == strcmp (key, "address"))
            addr = value;
    }

    if (!port) {
        fprintf (stderr, "Can't found %s.port!\n", sec);
        return -1;
    }

    if (!addr) {
        fprintf (stderr, "Can't found %s.address!\n", sec);
        return -1;
    }

    strncpy (addrbuf, addr, 256 - 1);
    strncpy (portbuf, port, 8 - 1);
    return 0;
}

static int
hev_config_parse_dns_upstream (const char *addr, const char *port,
                               struct sockaddr_in6 *saddr)
{
    unsigned long p = strtoul (port, NULL, 10);

    if (!p || p > 65535)
        return -1;

    memset (saddr, 0, sizeof (*saddr));
    saddr->sin6_family = AF_INET6;
    saddr->sin6_port = htons (p);

    if (inet_pton (AF_INET, addr, &saddr->sin6_addr.s6_addr[12]) == 1) {
        saddr->sin6_addr.s6_addr[10] = 0xff;
        saddr->sin6_addr.s6_addr[11] = 0xff;
        return 0;
    }

    if (inet_pton (AF_INET6, addr, &saddr->sin6_addr) == 1)
        return 0;

    return -1;
}

static int
hev_config_parse_dns_addr (yaml_document_t *doc, yaml_node_t *base,
                           const char *sec)
{
    yaml_node_pair_t *pair;
    HevConfigDNS *dns;
    const char *addr = NULL;
    const char *port = NULL;
    const char *upstream = NULL;
    const char *upstream_port = "53";

    if (!base || YAML_MAPPING_NODE != base->type)
        return -1;

    for (pair = base->data.mapping.pairs.start;
         pair < base->data.mapping.pairs.top; pair++) {
        yaml_node_t *node;
        const char *key, *value;

        if (!pair->key || !pair->value)
            continue;

        node = yaml_document_get_node (doc, pair->key);
        if (!node || YAML_SCALAR_NODE != node->type)
            break;
        key = (const char *)node->data.scalar.value;

        node = yaml_document_get_node (doc, pair->value);
        if (!node || YAML_SCALAR_NODE != node->type)
            break;
        value = (const char *)node->data.scalar.value;

        if (0 == strcmp (key, "port"))
            port = value;
        else if (0 == strcmp (key, "address"))
            addr = value;
        else if (0 == strcmp (key, "upstream"))
            upstream = value;
        else if (0 == strcmp (key, "upstream-port"))
            upstream_port = value;
    }

    if (!port) {
        fprintf (stderr, "Can't found %s.port!\n", sec);
        return -1;
    }

    if (!addr) {
        fprintf (stderr, "Can't found %s.address!\n", sec);
        return -1;
    }

    if (!upstream) {
        fprintf (stderr, "Can't found %s.upstream!\n", sec);
        return -1;
    }

    dns = realloc (dns_list, sizeof (HevConfigDNS) * (dns_count + 1));
    if (!dns)
        return -1;
    dns_list = dns;
    dns = &dns_list[dns_count];

    if (hev_config_parse_dns_upstream (upstream, upstream_port,
                                       &dns->upstream) < 0) {
        fprintf (stderr, "Invalid %s.upstream!\n", sec);
        return -1;
    }

    memset (dns->addr, 0, sizeof (dns->addr));
    memset (dns->port, 0, sizeof (dns->port));
    strncpy (dns->addr, addr, sizeof (dns->addr) - 1);
    strncpy (dns->port, port, sizeof (dns->port) - 1);
    dns_count++;

    return 0;
}

static int
hev_config_parse_dns (yaml_document_t *doc, yaml_node_t *base, const char *sec)
{
    yaml_node_item_t *item;

    if (!base || YAML_SEQUENCE_NODE != base->type)
        return hev_config_parse_dns_addr (doc, base, sec);

    for (item = base->data.sequence.items.start;
         item < base->data.sequence.items.top; item++) {
        yaml_node_t *node = yaml_document_get_node (doc, *item);

        if (hev_config_parse_dns_addr (doc, node, sec) < 0)
            return -1;
    }

    return 0;
}

static int
hev_config_parse_log_level (const char *value)
{
    if (0 == strcmp (value, "debug"))
        return HEV_LOGGER_DEBUG;
    else if (0 == strcmp (value, "info"))
        return HEV_LOGGER_INFO;
    else if (0 == strcmp (value, "error"))
        return HEV_LOGGER_ERROR;

    return HEV_LOGGER_WARN;
}

static int
hev_config_parse_misc (yaml_document_t *doc, yaml_node_t *base)
{
    yaml_node_pair_t *pair;
    int tcp_rw_timeout = -1;
    int udp_rw_timeout = -1;
    int udp_new_rw_timeout = -1;
    int rw_timeout = -1;

    if (!base || YAML_MAPPING_NODE != base->type)
        return -1;

    for (pair = base->data.mapping.pairs.start;
         pair < base->data.mapping.pairs.top; pair++) {
        yaml_node_t *node;
        const char *key, *value;

        if (!pair->key || !pair->value)
            continue;

        node = yaml_document_get_node (doc, pair->key);
        if (!node || YAML_SCALAR_NODE != node->type)
            break;
        key = (const char *)node->data.scalar.value;

        node = yaml_document_get_node (doc, pair->value);
        if (!node || YAML_SCALAR_NODE != node->type)
            break;
        value = (const char *)node->data.scalar.value;

        if (0 == strcmp (key, "task-stack-size"))
            task_stack_size = strtoul (value, NULL, 10);
        else if (0 == strcmp (key, "udp-recv-buffer-size"))
            udp_recv_buffer_size = strtoul (value, NULL, 10);
        else if (0 == strcmp (key, "udp-copy-buffer-nums"))
            udp_copy_buffer_nums = strtoul (value, NULL, 10);
        else if (0 == strcmp (key, "connect-timeout"))
            connect_timeout = strtoul (value, NULL, 10);
        else if (0 == strcmp (key, "read-write-timeout"))
            rw_timeout = strtoul (value, NULL, 10);
        else if (0 == strcmp (key, "tcp-read-write-timeout"))
            tcp_rw_timeout = strtoul (value, NULL, 10);
        else if (0 == strcmp (key, "udp-read-write-timeout"))
            udp_rw_timeout = strtoul (value, NULL, 10);
        else if (0 == strcmp (key, "udp-new-timeout"))
            udp_new_rw_timeout = strtoul (value, NULL, 10);
        else if (0 == strcmp (key, "pid-file"))
            strncpy (pid_file, value, 1024 - 1);
        else if (0 == strcmp (key, "log-file"))
            strncpy (log_file, value, 1024 - 1);
        else if (0 == strcmp (key, "log-level"))
            log_level = hev_config_parse_log_level (value);
        else if (0 == strcmp (key, "limit-nofile"))
            limit_nofile = strtol (value, NULL, 10);
    }

    if (tcp_rw_timeout <= 0)
        tcp_rw_timeout = rw_timeout;
    if (udp_rw_timeout <= 0)
        udp_rw_timeout = rw_timeout;

    if (tcp_rw_timeout > 0)
        tcp_read_write_timeout = tcp_rw_timeout;
    if (udp_rw_timeout > 0)
        udp_read_write_timeout = udp_rw_timeout;
    if (udp_new_rw_timeout > 0)
        udp_new_timeout = udp_new_rw_timeout;

    return 0;
}

static int
hev_config_parse_doc (yaml_document_t *doc)
{
    yaml_node_t *root;
    yaml_node_pair_t *pair;
    int min_task_stack_size;

    root = yaml_document_get_root_node (doc);
    if (!root || YAML_MAPPING_NODE != root->type)
        return -1;

    for (pair = root->data.mapping.pairs.start;
         pair < root->data.mapping.pairs.top; pair++) {
        yaml_node_t *node;
        const char *key;
        int res = 0;

        if (!pair->key || !pair->value)
            continue;

        node = yaml_document_get_node (doc, pair->key);
        if (!node || YAML_SCALAR_NODE != node->type)
            break;

        key = (const char *)node->data.scalar.value;
        node = yaml_document_get_node (doc, pair->value);

        if (0 == strcmp (key, "main"))
            res = hev_config_parse_main (doc, node);
        else if (0 == strcmp (key, "socks5"))
            res = hev_config_parse_server (doc, node, key, &srv);
        else if (0 == strcmp (key, "tcp"))
            res = hev_config_parse_addr (doc, node, key, tcp_address, tcp_port);
        else if (0 == strcmp (key, "udp"))
            res = hev_config_parse_addr (doc, node, key, udp_address, udp_port);
        else if (0 == strcmp (key, "dns"))
            res = hev_config_parse_dns (doc, node, key);
        else if (0 == strcmp (key, "misc"))
            res = hev_config_parse_misc (doc, node);

        if (res < 0)
            return -1;
    }

    min_task_stack_size = TASK_STACK_SIZE + UDP_BUF_SIZE * udp_copy_buffer_nums;
    if (task_stack_size < min_task_stack_size)
        task_stack_size = min_task_stack_size;

    return 0;
}

static void
hev_config_reset (void)
{
    workers = 1;
    task_stack_size = 0;
    udp_recv_buffer_size = 1048576;
    udp_copy_buffer_nums = 10;
    connect_timeout = 10000;
    tcp_read_write_timeout = 300000;
    udp_read_write_timeout = 60000;
    udp_new_timeout = 10000;
    limit_nofile = 65535;
    log_level = HEV_LOGGER_WARN;

    memset (&srv, 0, sizeof (srv));
    srv.addr_family = HEV_SOCKS5_ADDR_FAMILY_UNSPEC;
    memset (tcp_address, 0, sizeof (tcp_address));
    memset (tcp_port, 0, sizeof (tcp_port));
    memset (udp_address, 0, sizeof (udp_address));
    memset (udp_port, 0, sizeof (udp_port));
    free (dns_list);
    dns_list = NULL;
    dns_count = 0;
    memset (log_file, 0, sizeof (log_file));
    memset (pid_file, 0, sizeof (pid_file));
}

int
hev_config_init (const char *config_path)
{
    yaml_parser_t parser;
    yaml_document_t doc;
    FILE *fp;
    int res = -1;

    hev_config_reset ();

    if (!yaml_parser_initialize (&parser))
        goto exit;

    fp = fopen (config_path, "r");
    if (!fp) {
        fprintf (stderr, "Open %s failed!\n", config_path);
        goto free_parser;
    }

    yaml_parser_set_input_file (&parser, fp);
    if (!yaml_parser_load (&parser, &doc)) {
        fprintf (stderr, "Parse %s failed!\n", config_path);
        goto close_fp;
    }

    res = hev_config_parse_doc (&doc);
    yaml_document_delete (&doc);

close_fp:
    fclose (fp);
free_parser:
    yaml_parser_delete (&parser);
exit:
    return res;
}

unsigned int
hev_config_get_workers (void)
{
    return workers;
}

HevConfigServer *
hev_config_get_socks5_server (void)
{
    return &srv;
}

const char *
hev_config_get_tcp_address (void)
{
    if ('\0' == tcp_address[0])
        return NULL;

    return tcp_address;
}

const char *
hev_config_get_tcp_port (void)
{
    return tcp_port;
}

const char *
hev_config_get_udp_address (void)
{
    if ('\0' == udp_address[0])
        return NULL;

    return udp_address;
}

const char *
hev_config_get_udp_port (void)
{
    return udp_port;
}

int
hev_config_get_dns_count (void)
{
    return dns_count;
}

HevConfigDNS *
hev_config_get_dns (int index)
{
    return &dns_list[index];
}

int
hev_config_get_misc_task_stack_size (void)
{
    return task_stack_size;
}

int
hev_config_get_misc_udp_recv_buffer_size (void)
{
    return udp_recv_buffer_size;
}

int
hev_config_get_misc_udp_copy_buffer_nums (void)
{
    return udp_copy_buffer_nums;
}

int
hev_config_get_misc_connect_timeout (void)
{
    return connect_timeout;
}

int
hev_config_get_misc_tcp_read_write_timeout (void)
{
    return tcp_read_write_timeout;
}

int
hev_config_get_misc_udp_read_write_timeout (void)
{
    return udp_read_write_timeout;
}

int
hev_config_get_misc_udp_new_timeout (void)
{
    return udp_new_timeout;
}

int
hev_config_get_misc_limit_nofile (void)
{
    return limit_nofile;
}

const char *
hev_config_get_misc_pid_file (void)
{
    if ('\0' == pid_file[0])
        return NULL;

    return pid_file;
}

const char *
hev_config_get_misc_log_file (void)
{
    if ('\0' == log_file[0])
        return NULL;
    if (0 == strcmp (log_file, "null"))
        return NULL;

    return log_file;
}

int
hev_config_get_misc_log_level (void)
{
    return log_level;
}
