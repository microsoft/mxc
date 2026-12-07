// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

import koffi from 'koffi';
import { loadMxcFfi } from '../native-library.js';
import { MxcError } from '../v1/errors.js';
import { bindNativeFunction } from './native-function.js';
import {
  AbiErrorDetailType, createAbiErrorDetail, decodeString, nativeStatusError,
  type AbiErrorDetail,
} from './native-error.js';

type ParseFunction = (json: string, output: unknown[], error: AbiErrorDetail) => number;

/** @internal Owned JSON boundary, also used by deterministic cleanup tests. */
export interface DiagnosticsNativeFacade {
  parse: ParseFunction;
  freeString(pointer: unknown): void;
  freeError(error: AbiErrorDetail): void;
}

/** @internal Always releases result and error allocations, including mapping failures. */
export function readVerboseLoggingJsonWithNative(
  native: DiagnosticsNativeFacade,
  json: string,
  decode = decodeString,
): string {
  const output: unknown[] = [null];
  const error = createAbiErrorDetail();
  try {
    const status = native.parse(json, output, error);
    if (status !== 0) throw nativeStatusError(status, error);
    const result = decode(output[0]);
    if (result === undefined) {
      throw new MxcError('backend_error', 'native diagnostics reader returned no JSON');
    }
    return result;
  } finally {
    try {
      if (output[0] !== null && output[0] !== undefined && output[0] !== 0 && output[0] !== 0n) {
        native.freeString(output[0]);
      }
    } finally {
      native.freeError(error);
    }
  }
}

function loadDiagnosticsNative() {
  let native: ReturnType<typeof loadMxcFfi>;
  try {
    native = loadMxcFfi(undefined, { initializeRuntime: false });
  } catch (error) {
    throw setupError('load', error);
  }
  try {
    const facade: DiagnosticsNativeFacade = {
      parse: bindNativeFunction<ParseFunction>(native.handle, {
        symbol: 'mxc_parse_verbose_logging_document_json',
        result: 'int32_t',
        parameters: [
          'const char *',
          koffi.out(koffi.pointer('void *')),
          koffi.out(koffi.pointer(AbiErrorDetailType)),
        ],
      }),
      freeString: bindNativeFunction<(pointer: unknown) => void>(native.handle, {
        symbol: 'mxc_string_free', result: 'void', parameters: ['void *'],
      }),
      freeError: bindNativeFunction<(error: AbiErrorDetail) => void>(native.handle, {
        symbol: 'mxc_error_detail_free', result: 'void',
        parameters: [koffi.pointer(AbiErrorDetailType)],
      }),
    };
    return { library: native, facade };
  } catch (error) {
    native.handle.unload();
    throw setupError('bind', error);
  }
}

let sharedNative: ReturnType<typeof loadDiagnosticsNative> | undefined;

export function readVerboseLoggingJson(json: string): string {
  const native = sharedNative ??= loadDiagnosticsNative();
  return readVerboseLoggingJsonWithNative(native.facade, json);
}

function setupError(stage: 'load' | 'bind', error: unknown): MxcError {
  const diagnostic = error instanceof Error && error.message
    ? error.message : 'Unknown native library setup error.';
  return new MxcError({
    code: 'backend_error',
    message: `Unable to ${stage} the MXC native diagnostics reader: ${diagnostic}`,
    remediation: 'Install or rebuild the matching MXC native library for this SDK, operating system, and architecture.',
  });
}
