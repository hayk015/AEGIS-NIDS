"""
Model Evaluation and Comparison for NIDS.
Generates metrics table, bar plots, confusion matrices, and selects best model.
"""
import os
import joblib
import logging
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import numpy as np

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

def main():
    cur = os.path.dirname(os.path.abspath(__file__))
    while cur and cur != os.path.dirname(cur):
        if os.path.exists(os.path.join(cur, "results")) or os.path.exists(os.path.join(cur, "models")):
            break
        cur = os.path.dirname(cur)
    base_dir    = cur
    metrics_dir = os.path.join(base_dir, "results", "metrics")
    graphs_dir  = os.path.join(base_dir, "results", "graphs")
    cm_dir      = os.path.join(base_dir, "results", "confusion_matrices")
    models_dir  = os.path.join(base_dir, "models")
    
    os.makedirs(graphs_dir, exist_ok=True)
    os.makedirs(cm_dir, exist_ok=True)
    
    models = ['random_forest', 'extra_trees', 'xgboost']
    all_metrics = {}
    
    for model_name in models:
        metrics_file = os.path.join(metrics_dir, f"{model_name}_metrics.pkl")
        if os.path.exists(metrics_file):
            all_metrics[model_name] = joblib.load(metrics_file)
            logging.info(f"Loaded metrics for {model_name}")
        else:
            logging.warning(f"Metrics file not found for {model_name}: {metrics_file}")
            
    if not all_metrics:
        logging.error("No metrics found to compare. Please train at least one model.")
        return
        
    compare_data = []
    for model_name, metrics in all_metrics.items():
        compare_data.append({
            'Model': model_name,
            'Accuracy': metrics.get('Accuracy', 0.0),
            'Precision': metrics.get('Precision', 0.0),
            'Recall': metrics.get('Recall', 0.0),
            'F1-score': metrics.get('F1-score', 0.0),
            'FPR': metrics.get('FPR', 0.0),
            'FNR': metrics.get('FNR', 0.0),
            'Training Time (s)': metrics.get('Training Time', 0.0),
            'Prediction Time (s)': metrics.get('Prediction Time', 0.0)
        })
        
    df_compare = pd.DataFrame(compare_data)
    
    print("\n" + "=" * 80)
    print("                           MODEL COMPARISON SUMMARY")
    print("=" * 80)
    print(df_compare.to_string(index=False))
    print("=" * 80 + "\n")
    
    # Save comparison CSV
    csv_path = os.path.join(metrics_dir, "model_comparison.csv")
    df_compare.to_csv(csv_path, index=False)
    logging.info(f"Saved comparison table to {csv_path}")

    # Generate bar charts for performance metrics
    metrics_to_plot = ['Accuracy', 'Precision', 'Recall', 'F1-score']
    df_melted = df_compare.melt(id_vars=['Model'], value_vars=metrics_to_plot, var_name='Metric', value_name='Score')
    
    plt.figure(figsize=(10, 6))
    sns.barplot(data=df_melted, x='Metric', y='Score', hue='Model', palette='viridis')
    plt.title('NIDS Model Performance Comparison', fontsize=14, fontweight='bold')
    plt.ylim(0, 1.05)
    plt.grid(axis='y', linestyle='--', alpha=0.7)
    plt.legend(loc='lower right')
    plt.tight_layout()
    plt_path = os.path.join(graphs_dir, 'model_comparison.png')
    plt.savefig(plt_path, dpi=300)
    plt.close()
    logging.info(f"Saved comparison chart to {plt_path}")
    
    # Generate Confusion Matrix Heatmaps
    for model_name, metrics in all_metrics.items():
        if 'Confusion Matrix' in metrics:
            cm = metrics['Confusion Matrix']
            plt.figure(figsize=(6, 5))
            sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', 
                        xticklabels=['NORMAL', 'ATTACK'],
                        yticklabels=['NORMAL', 'ATTACK'])
            plt.title(f'Confusion Matrix - {model_name}', fontsize=12, fontweight='bold')
            plt.xlabel('Predicted Label')
            plt.ylabel('True Label')
            plt.tight_layout()
            cm_path = os.path.join(cm_dir, f'{model_name}_cm.png')
            plt.savefig(cm_path, dpi=300)
            plt.close()
            logging.info(f"Saved confusion matrix for {model_name} to {cm_path}")
            
    # Select best model based on F1-score
    best_model_row = df_compare.loc[df_compare['F1-score'].idxmax()]
    best_model = best_model_row['Model']
    logging.info(f"Recommended Best Model based on F1-score: {best_model} (F1: {best_model_row['F1-score']:.4f})")
    
    best_model_path = os.path.join(models_dir, 'best_model.txt')
    with open(best_model_path, 'w') as f:
        f.write(best_model)
    logging.info(f"Saved best model name to {best_model_path}")

if __name__ == "__main__":
    main()
