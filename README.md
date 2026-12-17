# TP3 — Monitorização e Controlo de QoS via VNFs

Qualidade de Serviço na Internet · Universidade do Minho · Grupo 10

## Como correr

**Requisitos em Ubuntu:** Make, Vagrant e VirtualBox.

Na raiz do repositório, arrancar a VM, verificar o ambiente e criar a topologia:

```bash
make up
make verificar teste
make topologia
```

Para ativar a cadeia de VNFs, o controlo de acesso e o controlador:

```bash
make controlador
```

Deixar o controlador a correr. Noutro terminal, abrir o painel:

```bash
make painel
```

O painel fica disponível em [localhost:8501](http://localhost:8501). O ficheiro [topologia.xml](topologia.xml) pode ser aberto no CORE para consultar a topologia.

No fim, parar o controlador com `Ctrl+C` e desligar a VM:

```bash
make parar
vagrant halt
```