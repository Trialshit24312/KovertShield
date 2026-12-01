using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using KovertShield.ViewModels;

namespace KovertShield.Views;

public partial class ToolsView : UserControl
{
    public ToolsView() => InitializeComponent();

    private void CheckPassword_Click(object sender, RoutedEventArgs e) => Check();

    private void PasswordInput_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter) Check();
    }

    private void Check()
    {
        if (DataContext is ToolsViewModel vm && vm.CheckPasswordCommand.CanExecute(null))
        {
            // The password goes straight to the check and is never stored in the view model.
            vm.CheckPasswordCommand.Execute(PasswordInput.Password);
            PasswordInput.Clear();
        }
    }
}
