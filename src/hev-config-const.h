/*
 ============================================================================
 Name        : hev-config-const.h
 Author      : Heiher <r@hev.cc>
 Copyright   : Copyright (c) 2017 - 2024 hev
 Description : Config Const
 ============================================================================
 */

#ifndef __HEV_CONFIG_CONST_H__
#define __HEV_CONFIG_CONST_H__

#define MAJOR_VERSION (2)
#define MINOR_VERSION (14)
#define MICRO_VERSION (0)

#define TSOCKS_MAX_CACHED (64)

static const int TASK_STACK_SIZE = 8192;
static const int UDP_BUF_SIZE = 1500;
static const int UDP_POOL_SIZE = 512;
static const int UDP_STREAM_TIME = 2000;
static const int SESSION_IDLE_RELEASE_TIME = 1000;

#endif /* __HEV_CONFIG_CONST_H__ */
