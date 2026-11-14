/*
 * Copyright 2015 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 */

#include "TeegrisGateKeeper.h"
#include <android-base/logging.h>
#include <android-base/properties.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace gatekeeper {

TeegrisGateKeeper::TeegrisGateKeeper() : context(nullptr), session(nullptr) {
    int fd;
    size_t size;
    struct stat st;
    void* data;
    TEEC_Result res;

    for (int i = 0; i < 100; i++) {
        if (android::base::GetProperty("vendor.tzdaemon", "") == "Ready" ||
            android::base::GetProperty("vendor.tzts_daemon", "") == "Ready") {
            break;
        }
        usleep(100000);
    }

    res = TEEC_InitializeContext(NULL, &context);
    if (res != TEEC_SUCCESS) {
        LOG(ERROR) << "TEEC_InitializeContext failed: " << res;
        return;
    }

    fd = open(TA_PATH, O_RDONLY);
    if (fd < 0) {
        LOG(ERROR) << "failed to open " << TA_PATH << ": " << strerror(errno);
        return;
    }

    if (fstat(fd, &st) != 0) {
        LOG(ERROR) << "fstat failed: " << strerror(errno);
        close(fd);
        return;
    }

    size = st.st_size;
    data = malloc(size);
    if (!data) {
        LOG(ERROR) << "failed to allocate memory for TA";
        close(fd);
        return;
    }

    if (read(fd, data, size) != (ssize_t)size) {
        LOG(ERROR) << "failed to read TA: " << strerror(errno);
        free(data);
        close(fd);
        return;
    }
    close(fd);

    res = TEECS_OpenSession(&context, &session, TA_UUID, data, size, 0, NULL, NULL, NULL);
    free(data);
    if (res != TEEC_SUCCESS) {
        LOG(ERROR) << "TEECS_OpenSession failed: " << res;
        return;
    }

    enroll_payload.inout.buffer = &enroll_mem;
    shmem_sz_cmd.buffer = &verify_mem;
    TEEC_RegisterSharedMemory(&context, &shmem_sz_cmd);
    verify_payload.inout.buffer = &shmem_sz_cmd.buffer;
    verify_payload.enrolled_password_handle.buffer = &shmem_sz_pwd_handle.buffer;
    verify_payload.provided_password.buffer = &shmem_sz_pwd.buffer;
}

TeegrisGateKeeper::~TeegrisGateKeeper() {
    if (session) {
        TEEC_ReleaseSharedMemory(&shmem_sz_cmd);
        TEEC_CloseSession(&session);
    }
    if (context) {
        TEEC_FinalizeContext(&context);
    }
}

void TeegrisGateKeeper::Enroll(const EnrollRequest& request, EnrollResponse* response) {
    uint8_t* enrolled_password_handle;

    if (!session) {
        LOG(ERROR) << "session not open";
        response->error = ERROR_UNKNOWN;
        return;
    }

    enroll_mem.password_handle_length = sizeof(enroll_mem.password_handle_buffer);
    enroll_mem.user_id = request.user_id;

    enroll_payload.current_password_handle.buffer = request.password_handle.Data<uint8_t>();
    enroll_payload.current_password_handle.size = request.password_handle.size();
    enroll_payload.current_password.buffer = request.enrolled_password.Data<uint8_t>();
    enroll_payload.current_password.size = request.enrolled_password.size();
    enroll_payload.desired_password.buffer = request.provided_password.Data<uint8_t>();
    enroll_payload.desired_password.size = request.provided_password.size();

    TEEC_InvokeCommand(&session, TZ_ENROLL_CMD, &enroll_payload, NULL);
    response->error = enroll_mem.error;

    if (response->error == ERROR_NONE) {
        enrolled_password_handle = (uint8_t*)malloc(enroll_mem.password_handle_length);
        memcpy(enrolled_password_handle, enroll_mem.password_handle_buffer,
               enroll_mem.password_handle_length);
        response->SetEnrolledPasswordHandle(
                SizedBuffer(enrolled_password_handle, enroll_mem.password_handle_length));
    } else if (response->error == ERROR_RETRY) {
        response->retry_timeout = enroll_mem.retry_timeout;
    }
}

void TeegrisGateKeeper::Verify(const VerifyRequest& request, VerifyResponse* response) {
    uint8_t* auth_token;

    if (!session) {
        LOG(ERROR) << "session not open";
        response->error = ERROR_UNKNOWN;
        return;
    }

    verify_mem.challenge = request.challenge;
    verify_mem.auth_token_length = sizeof(verify_mem.auth_token_buffer);
    verify_mem.user_id = request.user_id;

    shmem_sz_pwd_handle.buffer = request.password_handle.Data<uint8_t>();
    shmem_sz_pwd_handle.size = request.password_handle.size();
    verify_payload.enrolled_password_handle.size = shmem_sz_pwd_handle.size;
    shmem_sz_pwd.buffer = request.provided_password.Data<uint8_t>();
    shmem_sz_pwd.size = request.provided_password.size();
    verify_payload.provided_password.size = shmem_sz_pwd.size;

    TEEC_RegisterSharedMemory(&context, &shmem_sz_pwd_handle);
    TEEC_RegisterSharedMemory(&context, &shmem_sz_pwd);
    TEEC_InvokeCommand(&session, TZ_VERIFY_CMD, &verify_payload, NULL);
    TEEC_ReleaseSharedMemory(&shmem_sz_pwd_handle);
    TEEC_ReleaseSharedMemory(&shmem_sz_pwd);
    response->error = verify_mem.error;

    if (response->error == ERROR_NONE) {
        auth_token = (uint8_t*)malloc(verify_mem.auth_token_length);
        memcpy(auth_token, shmem_sz_cmd.buffer, verify_mem.auth_token_length);
        response->SetVerificationToken(SizedBuffer(auth_token, verify_mem.auth_token_length));
        response->request_reenroll = verify_mem.request_reenroll;
    } else if (response->error == ERROR_RETRY) {
        response->retry_timeout = verify_mem.retry_timeout;
    }
}

}  // namespace gatekeeper
