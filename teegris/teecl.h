/*
 * SPDX-FileCopyrightText: The LineageOS Project
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdint.h>

#define TEEC_VALUE_INPUT 1
#define TEEC_VALUE_OUTPUT 2

#define TEEC_SUCCESS 0
typedef uint32_t TEEC_Result;

void TEEC_AllocateSharedMemory(void**, void*);
void TEEC_CloseSession(void**);
void TEEC_FinalizeContext(void**);
TEEC_Result TEEC_InitializeContext(void*, void**);
void TEEC_InvokeCommand(void**, int, void*, int*);
void TEEC_RegisterSharedMemory(void**, void*);
void TEEC_ReleaseSharedMemory(void*);
TEEC_Result TEECS_OpenSession(void**, void**, const char*, void*, size_t, int, void*, void*, int*);
