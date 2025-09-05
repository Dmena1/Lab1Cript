# MitM.py
import sys
from scapy.all import rdpcap, ICMP, Raw
from termcolor import colored
import os

# --- Función Cifrado César (descifrar) ---
def descifrar_cesar(texto, desplazamiento):
    resultado = ""
    for char in texto:
        if 'a' <= char <= 'z':  # Solo letras minúsculas
            nuevo = (ord(char) - ord('a') - desplazamiento) % 26 + ord('a')
            resultado += chr(nuevo)
        else:
            resultado += char
    return resultado

# --- Función para probar todas las combinaciones ---
def analizar_combinaciones(mensaje_cifrado):
    print("\nPosibles descifrados:\n")

    objetivo = "criptografia y seguridad"
    mejor_score = -1
    mejor_texto = ""
    mejor_d = 0

    resultados = []

    for d in range(26):
        texto = descifrar_cesar(mensaje_cifrado, d)
        # Métrica simple: cantidad de caracteres que coinciden con la frase objetivo
        score = sum(1 for a, b in zip(texto, objetivo) if a == b)

        if score > mejor_score:
            mejor_score = score
            mejor_texto = texto
            mejor_d = d

        resultados.append((d, texto))

    # Imprimir resultados, coloreando solo la opción más cercana
    for d, texto in resultados:
        if d == mejor_d:
            print(colored(f"Desplazamiento {d:2}: {texto}", 'green'))
        else:
            print(f"Desplazamiento {d:2}: {texto}")

# --- Filtrar solo paquetes stealth ---
def es_paquete_stealth(pkt):
    return (
        ICMP in pkt and
        pkt[ICMP].type == 8 and  # Solo Echo Request
        Raw in pkt and
        len(pkt[Raw].load) == 1  # Solo 1 byte = tráfico stealth
    )

# --- Leer archivo .pcapng ---
def analizar_archivo(pcap_file):
    print(f"[*] Leyendo paquetes desde archivo: {pcap_file}")
    paquetes = rdpcap(pcap_file)

    # Filtrar solo paquetes stealth válidos
    filtrados = [pkt for pkt in paquetes if es_paquete_stealth(pkt)]
    print(f"[*] {len(filtrados)} paquetes stealth encontrados en el archivo.")
    return filtrados

# --- Función principal ---
def main():
    if len(sys.argv) < 2:
        print("Uso: python3 MitM.py <archivo.pcapng>")
        sys.exit(1)

    pcap_file = sys.argv[1]

    if not os.path.isfile(pcap_file) or not pcap_file.endswith(('.pcapng', '.pcap')):
        print("[!] El archivo especificado no es válido o no tiene extensión .pcapng/.pcap")
        sys.exit(1)

    # 1) Leer paquetes del archivo
    paquetes = analizar_archivo(pcap_file)

    if not paquetes:
        print("[!] No se encontraron paquetes stealth en el archivo.")
        sys.exit(1)

    # 2) Ordenar por número de secuencia ICMP
    paquetes_ordenados = sorted(paquetes, key=lambda p: p[ICMP].seq)

    # 3) Reconstruir el mensaje cifrado
    mensaje_cifrado = "".join(pkt[Raw].load.decode(errors="ignore") for pkt in paquetes_ordenados)

    # El último carácter debe ser descartado (siempre 'b')
    if mensaje_cifrado.endswith('b'):
        mensaje_cifrado = mensaje_cifrado[:-1]

    print(f"\nMensaje capturado (cifrado): {mensaje_cifrado}")

    # 4) Probar todas las combinaciones de descifrado
    analizar_combinaciones(mensaje_cifrado)

if __name__ == "__main__":
    main()
    #
