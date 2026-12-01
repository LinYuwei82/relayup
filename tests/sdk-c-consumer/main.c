/* SDK 的纯 C 消费者冒烟：只包含安装出来的 relayup/ffi.h，走 check 与 stage。
 * 用法: relayup_sdk_c_consumer <fixture-root> <updater-exe> */
#include "relayup/ffi.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fail(const char *what)
{
    fprintf(stderr, "SDK_C_CONSUMER_FAIL: %s\n", what);
    return 1;
}

static char *read_text(const char *path)
{
    FILE *file = fopen(path, "rb");
    if (!file)
        return NULL;
    if (fseek(file, 0, SEEK_END) != 0 || ftell(file) < 0) {
        fclose(file);
        return NULL;
    }
    const long size = ftell(file);
    if (fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        return NULL;
    }
    char *buffer = (char *)malloc((size_t)size + 1);
    if (!buffer) {
        fclose(file);
        return NULL;
    }
    size_t got = fread(buffer, 1, (size_t)size, file);
    fclose(file);
    buffer[got] = '\0';
    while (got > 0 && (buffer[got - 1] == '\n' || buffer[got - 1] == '\r' ||
                       buffer[got - 1] == ' ' || buffer[got - 1] == '\t'))
        buffer[--got] = '\0';
    return buffer;
}

static char *join_path(const char *left, const char *right)
{
    const size_t left_len = strlen(left);
    const size_t right_len = strlen(right);
    char *path = (char *)malloc(left_len + right_len + 2);
    if (!path)
        return NULL;
    memcpy(path, left, left_len);
    path[left_len] = '/';
    memcpy(path + left_len + 1, right, right_len + 1);
    return path;
}

static void on_progress(uint64_t done, uint64_t total, void *user_data)
{
    (void)done;
    (void)total;
    ++*(int *)user_data;
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: %s <fixture-root> <updater-exe>\n", argv[0]);
        return 2;
    }
    if (relayup_abi_version() != RELAYUP_ABI_VERSION)
        return fail("relayup_abi_version 与头文件不一致");
    if (!relayup_build_info() || !strstr(relayup_build_info(), "compiler="))
        return fail("relayup_build_info 缺失");

    char *feed = join_path(argv[1], "feed");
    char *work = join_path(argv[1], "work");
    char *install = join_path(argv[1], "install");
    char *key_path = join_path(argv[1], "public_key.txt");
    char *public_key = key_path ? read_text(key_path) : NULL;
    int status = 1;
    relayup_check_result checked;
    relayup_error error;
    relayup_manager *manager = NULL;
    memset(&checked, 0, sizeof(checked));
    memset(&error, 0, sizeof(error));

    if (!feed || !work || !install || !public_key) {
        status = fail("读取 fixture 失败");
        goto out;
    }

    relayup_options options;
    memset(&options, 0, sizeof(options));
    options.abi_version = RELAYUP_ABI_VERSION;
    options.struct_size = (uint32_t)sizeof(options);
    options.product = "sdk-c-consumer";
    options.work_root = work;
    options.install_root = install;
    options.updater_exe = argv[2];
    options.relaunch_exe = "app.txt";
    options.keep_backups = 1;

    relayup_provider_options provider;
    memset(&provider, 0, sizeof(provider));
    provider.abi_version = RELAYUP_ABI_VERSION;
    provider.struct_size = (uint32_t)sizeof(provider);
    provider.kind = RELAYUP_PROVIDER_FILESYSTEM;
    provider.root = feed;

    manager = relayup_manager_create(&options, &provider, public_key, &error);
    if (!manager) {
        fprintf(stderr, "SDK_C_CONSUMER_FAIL: create: %s\n",
                error.message ? error.message : "(no message)");
        relayup_error_free(&error);
        status = 1;
        goto out;
    }
    if (relayup_manager_check(manager, "1.0.0", 1, &checked, &error) != RELAYUP_ERROR_NONE) {
        fprintf(stderr, "SDK_C_CONSUMER_FAIL: check: %s\n",
                error.message ? error.message : "(no message)");
        relayup_error_free(&error);
        status = 1;
        goto out;
    }
    if (checked.available != 1 || !checked.version || strcmp(checked.version, "1.1.0") != 0 ||
        checked.build != 2) {
        status = fail("check 结果与 fixture 不符");
        goto out;
    }

    int progress_calls = 0;
    if (relayup_manager_download_and_stage(manager, on_progress, &progress_calls, &error) !=
        RELAYUP_ERROR_NONE) {
        fprintf(stderr, "SDK_C_CONSUMER_FAIL: stage: %s\n",
                error.message ? error.message : "(no message)");
        relayup_error_free(&error);
        status = 1;
        goto out;
    }
    if (progress_calls <= 0)
        status = fail("stage 未触发进度回调");
    else if (relayup_manager_state(manager) != RELAYUP_STATE_STAGED)
        status = fail("stage 后状态不是 STAGED");
    else if (!relayup_manager_journal_path(manager) || !relayup_manager_journal_path(manager)[0])
        status = fail("stage 后 journal 路径为空");
    else {
        printf("SDK_C_CONSUMER_OK: abi=%d %s\n", relayup_abi_version(), relayup_build_info());
        status = 0;
    }

out:
    relayup_check_result_free(&checked);
    if (manager)
        relayup_manager_destroy(manager);
    free(feed);
    free(work);
    free(install);
    free(key_path);
    free(public_key);
    return status;
}
