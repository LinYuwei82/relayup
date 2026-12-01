/* 纯 C 冒烟测试：只包含公开头文件 relayup/ffi.h，不依赖 C++ 内部 API。 */
#include "relayup/ffi.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#endif

#ifndef RELAYUP_EXPECTED_VERSION
#error "RELAYUP_EXPECTED_VERSION 未定义"
#endif

_Static_assert(RELAYUP_ABI_VERSION == 5, "relayup C ABI 版本变化时需同步更新此测试");

/* C ABI 传入的是 UTF-8 路径；Windows 的 fopen 按 ANSI 解释，这里改用宽字符打开。 */
#ifdef _WIN32
static FILE *open_utf8_read(const char *path)
{
    const int size = MultiByteToWideChar(CP_UTF8, 0, path, -1, NULL, 0);
    wchar_t *wide = (wchar_t *)malloc((size_t)size * sizeof(wchar_t));
    if (!wide)
        return NULL;
    MultiByteToWideChar(CP_UTF8, 0, path, -1, wide, size);
    FILE *file = _wfopen(wide, L"rb");
    free(wide);
    return file;
}
#else
static FILE *open_utf8_read(const char *path)
{
    return fopen(path, "rb");
}
#endif

static int fail(const char *what)
{
    fprintf(stderr, "C_ABI_SMOKE_FAIL: %s\n", what);
    return 1;
}

static char *read_text(const char *path)
{
    FILE *file = open_utf8_read(path);
    if (!file)
        return NULL;
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return NULL;
    }
    const long size = ftell(file);
    if (size < 0 || fseek(file, 0, SEEK_SET) != 0) {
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
    int *calls = (int *)user_data;
    (void)done;
    (void)total;
    ++*calls;
}

static int run(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: %s <fixture-root> <updater-exe>\n", argv[0]);
        return 2;
    }
    if (relayup_abi_version() != RELAYUP_ABI_VERSION) {
        fprintf(stderr, "C_ABI_SMOKE_FAIL: relayup_abi_version()=%d, expected %d\n",
                relayup_abi_version(), RELAYUP_ABI_VERSION);
        return 1;
    }
    if (!relayup_build_info() || !strstr(relayup_build_info(), "abi=") ||
        !strstr(relayup_build_info(), "compiler=")) {
        fprintf(stderr, "C_ABI_SMOKE_FAIL: relayup_build_info()=%s\n",
                relayup_build_info() ? relayup_build_info() : "(null)");
        return 1;
    }
    if (strcmp(relayup_version(), RELAYUP_EXPECTED_VERSION) != 0) {
        fprintf(stderr, "C_ABI_SMOKE_FAIL: relayup_version()=%s, expected %s\n",
                relayup_version(), RELAYUP_EXPECTED_VERSION);
        return 1;
    }

    const char *root = argv[1];
    char *feed = join_path(root, "feed");
    char *work = join_path(root, "work");
    char *install = join_path(root, "install");
    char *key_path = join_path(root, "public_key.txt");
    char *public_key = key_path ? read_text(key_path) : NULL;
    if (!feed || !work || !install || !key_path || !public_key) {
        free(feed);
        free(work);
        free(install);
        free(key_path);
        free(public_key);
        return fail("读取 fixture 失败");
    }

    relayup_options options;
    memset(&options, 0, sizeof(options));
    options.abi_version = RELAYUP_ABI_VERSION;
    options.struct_size = (uint32_t)sizeof(options);
    options.product = "c-abi-smoke";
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

    relayup_error error;
    memset(&error, 0, sizeof(error));
    relayup_manager *manager =
        relayup_manager_create(&options, &provider, public_key, &error);
    if (!manager) {
        fprintf(stderr, "C_ABI_SMOKE_FAIL: create: %s\n",
                error.message ? error.message : "(no message)");
        relayup_error_free(&error);
        free(feed);
        free(work);
        free(install);
        free(key_path);
        free(public_key);
        return 1;
    }

    int status = 0;
    relayup_check_result checked;
    memset(&checked, 0, sizeof(checked));
    if (relayup_manager_check(manager, "1.0.0", 1, &checked, &error) != RELAYUP_ERROR_NONE) {
        fprintf(stderr, "C_ABI_SMOKE_FAIL: check: %s\n",
                error.message ? error.message : "(no message)");
        relayup_error_free(&error);
        status = 1;
        goto done;
    }
    if (checked.available != 1 || !checked.version || strcmp(checked.version, "1.1.0") != 0 ||
        checked.build != 2) {
        status = fail("check 结果与 fixture 不符");
        goto done;
    }
    relayup_check_result_free(&checked);

    {
        int progress_calls = 0;
        if (relayup_manager_download_and_stage(manager, on_progress, &progress_calls, &error) !=
            RELAYUP_ERROR_NONE) {
            fprintf(stderr, "C_ABI_SMOKE_FAIL: stage: %s\n",
                    error.message ? error.message : "(no message)");
            relayup_error_free(&error);
            status = 1;
            goto done;
        }
        if (progress_calls <= 0)
            status = fail("stage 未触发进度回调");
        else if (relayup_manager_state(manager) != RELAYUP_STATE_STAGED)
            status = fail("stage 后状态不是 STAGED");
        else if (relayup_manager_journal_path(manager) == NULL ||
                 relayup_manager_journal_path(manager)[0] == '\0')
            status = fail("stage 后 journal 路径为空");
    }

done:
    relayup_check_result_free(&checked);
    relayup_manager_destroy(manager);
    free(feed);
    free(work);
    free(install);
    free(key_path);
    free(public_key);
    if (status != 0)
        return status;
    printf("C_ABI_SMOKE_OK (ABI %d)\n", RELAYUP_ABI_VERSION);
    return 0;
}

/* Windows 的 main(char**) 拿到的是系统 ANSI（CP936）参数，而 C ABI 约定字符串为 UTF-8；
   这里用 wmain 转成 UTF-8，避免中文路径在冒烟工具里变成乱码。 */
#ifdef _WIN32
static char *utf8_from_wide(const wchar_t *text)
{
    const int size = WideCharToMultiByte(CP_UTF8, 0, text, -1, NULL, 0, NULL, NULL);
    char *out = (char *)malloc((size_t)size);
    if (out)
        WideCharToMultiByte(CP_UTF8, 0, text, -1, out, size, NULL, NULL);
    return out;
}

int wmain(int argc, wchar_t **argv)
{
    char **args = (char **)calloc((size_t)argc + 1, sizeof(char *));
    if (!args)
        return 1;
    for (int i = 0; i < argc; ++i)
        args[i] = utf8_from_wide(argv[i]);
    const int rc = run(argc, args);
    for (int i = 0; i < argc; ++i)
        free(args[i]);
    free(args);
    return rc;
}
#else
int main(int argc, char **argv)
{
    return run(argc, argv);
}
#endif
