/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 The TokTok Team */

#include "toxprpl_bootstrap.h"

#include <glib.h>

/* Snapshot from https://nodes.tox.chat/json. */
static const Toxprpl_Node k_builtin_nodes[] = {
    {"144.217.167.73", 33445, 33445, "7E5668E0EE09E19F320AD47902419331FFEE147BB3606769CFBE921A2A2FD34C"},
    {"205.185.115.131", 53, 33445, "3091C6BEB2A993F1C6300C16549FABA67098FF3D62C6D253828B531470B53D68"},
    {"tox1.mf-net.eu", 33445, 33445, "B3E5FA80DC8EBD1149AD2AB35ED8B85BD546DEDE261CA593234C619249419506"},
    {"139.162.110.188", 33445, 33445, "F76A11284547163889DDC89A7738CF271797BF5E5E220643E97AD3C7E7903D55"},
    {"tox2.mf-net.eu", 33445, 33445, "70EA214FDE161E7432530605213F18F7427DC773E276B3E317A07531F548545F"},
    {"172.105.109.31", 33445, 33445, "D46E97CF995DC1820B92B7D899E152A217D36ABE22730FEA4B6BF1BFC06C617C"},
    {"144.172.88.203", 33445, 33445, "2016A0F2797EE3A8B004BA623F11AAFC8146F1B8F45107232A1A1AECCE856674"},
    {"172.104.215.182", 33445, 33445, "DA2BD927E01CD05EBCC2574EBE5BEBB10FF59AE0B2105A7D1E2B40E49BB20239"},
    {"tox.initramfs.io", 33445, 33445, "3F0A45A268367C1BEA652F258C85F4A66DA76BCAA667A49E770BCC4917AB6A25"},
    {"tox3.mf-net.eu", 33445, 33445, "F4FC9398B7167668ED2BCF85634E04D4CDCDD2F95DA5F305BD234888B6E6A771"},
    {"188.214.122.30", 33445, 33445, "2A9F7A620581D5D1B09B004624559211C5ED3D1D712E8066ACDB0896A7335705"},
    {"95.181.230.108", 33445, 33445, "B5FFECB4E4C26409EBB88DB35793E7B39BFA3BA12AC04C096950CB842E3E130A"},
    {"tox4.mf-net.eu", 33445, 33445, "DCD342A0D5E2AA8E35C2BD2C7988F906EEB631B35100170A7F30E77D7F596442"},
    {"188.245.84.166", 33445, 443, "96B66D300BA2B59B98FC42DB1325E7092388F0379593E680ABDBEA03B9C9CE03"},
    {"86.107.187.54", 33445, 33445, "2C0F90965134C7BEFAFE72B077A19221628D7045BB51C1165A2C75CDB2B32634"},
    {"119.59.101.63", 33445, 443, "197F746696062FA3BD07BB3BC0656ABD6692B4DAA27DACF0F474754F2B09B060"},
    {"172.86.77.39", 33445, 33445, "AFFD3FAD3460E62A894E439534B27E5A5DCFE379C1C0FB78DEF1B150A87E900F"},
    {"5.19.249.240", 38296, 38296, "DA98A4C0CD7473A133E115FEA2EBDAEEA2EF4F79FD69325FC070DA4DE4BA3238"},
};

const Toxprpl_Node *toxprpl_builtin_nodes(size_t *count)
{
    if (count != NULL) {
        *count = G_N_ELEMENTS(k_builtin_nodes);
    }
    return k_builtin_nodes;
}

size_t toxprpl_bootstrap_pick(const Toxprpl_Node **out, size_t max_nodes, bool ip_only)
{
    if (out == NULL || max_nodes == 0) {
        return 0;
    }
    const size_t total = G_N_ELEMENTS(k_builtin_nodes);
    const size_t offset = (size_t)g_random_int_range(0, (gint32)total);
    size_t picked = 0;

    for (size_t i = 0; i < total && picked < max_nodes; ++i) {
        const Toxprpl_Node *node = &k_builtin_nodes[(offset + i) % total];
        if (ip_only && !g_hostname_is_ip_address(node->host)) {
            continue;
        }
        out[picked++] = node;
    }
    return picked;
}

bool toxprpl_bootstrap_ip(
    Tox *tox,
    const char *ip,
    uint16_t udp_port,
    uint16_t tcp_port,
    const uint8_t key[TOX_PUBLIC_KEY_SIZE])
{
    if (tox == NULL || ip == NULL || key == NULL || !g_hostname_is_ip_address(ip)) {
        return false;
    }
    bool added = false;
    if (udp_port != 0) {
        added = tox_bootstrap(tox, ip, udp_port, key, NULL);
    }
    if (tcp_port != 0) {
        added = tox_add_tcp_relay(tox, ip, tcp_port, key, NULL) || added;
    }
    return added;
}
