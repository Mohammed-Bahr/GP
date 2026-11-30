import kagglehub

# Download latest version directly into the current directory
path = kagglehub.dataset_download(
    "chethuhn/network-intrusion-dataset",
    output_dir=".",
)

print("Path to dataset files:", path)
