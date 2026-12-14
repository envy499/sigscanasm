cmake_minimum_required(VERSION 3.20)
project(sigscanasm C)

set(CMAKE_C_STANDARD 11)

# Подключаем ассемблер NASM, формат объектных файлов 64-битный ELF
set(CMAKE_ASM_NASM_OBJECT_FORMAT elf64)
enable_language(ASM_NASM)

# Отладочная информация для ассемблерного кода
set(CMAKE_ASM_NASM_FLAGS_DEBUG "-g -F dwarf")

add_executable(sigscanasm src/main.c src/scanner.asm)